//! Minimal HTTP/1.1 GET client for upgrade downloads (protocol.md 8.x).
//! One request per connection, `Connection: close`, no chunked bodies.

use anyhow::{anyhow, bail, Context, Result};
use sha2::Digest;
use std::io::Write;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::rustls;
use tokio_rustls::TlsConnector;

const MAX_REDIRECTS: usize = 3;
const MAX_HEADER_SIZE: usize = 16 * 1024;
/// Bound the handshake so a peer that accepts TCP and then speaks only HTTP
/// fails the attempt and the download can retry over plain HTTP. The outer
/// download budget is 300s; without this, that peer waits out the whole budget.
const TLS_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

trait Conn: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Conn for T {}

#[derive(Debug, PartialEq)]
struct Url {
    https: bool,
    host: String,
    port: u16,
    /// Path and query, case preserved.
    path: String,
}

fn parse_url(url: &str) -> Result<Url> {
    let (https, rest) = match url.split_once("://") {
        Some((s, r)) if s.eq_ignore_ascii_case("https") => (true, r),
        Some((s, r)) if s.eq_ignore_ascii_case("http") => (false, r),
        _ => bail!("url must start with http:// or https://"),
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let mut path = tail.split('#').next().unwrap_or("").to_string();
    if !path.starts_with('/') {
        path.insert(0, '/');
    }
    if authority.contains('@') {
        bail!("credentials in url are not supported");
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(']') || h.ends_with(']') => (
            h.to_string(),
            p.parse::<u16>().context("invalid port in url")?,
        ),
        _ => (authority.to_string(), if https { 443 } else { 80 }),
    };
    if host.is_empty() {
        bail!("empty host in url");
    }
    Ok(Url {
        https,
        host,
        port,
        path,
    })
}

/// Lowercased host of an `http(s)://` or `ws(s)://` URL, without brackets
/// or port. Download hosts are compared with this.
pub fn host_of(url: &str) -> Result<String> {
    let mapped = match url.split_once("://") {
        Some((s, r)) if s.eq_ignore_ascii_case("ws") => format!("http://{r}"),
        Some((s, r)) if s.eq_ignore_ascii_case("wss") => format!("https://{r}"),
        _ => url.to_string(),
    };
    Ok(normalize_host(&parse_url(&mapped)?.host))
}

fn normalize_host(h: &str) -> String {
    h.trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

/// Where an upgrade download may come from; derived from `server`.
#[derive(Clone, Debug, Default)]
pub struct Source {
    /// Host of `server.url`; every hop must use it.
    pub host: String,
    /// `server.insecure`: skip certificate verification.
    pub insecure: bool,
}

impl Source {
    pub fn new(server: &crate::types::ServerConfig) -> Self {
        Source {
            host: host_of(&server.url).unwrap_or_default(),
            insecure: server.insecure,
        }
    }
}

/// Certificate verifier for `server.insecure: true`: accepts any
/// certificate but still checks handshake signatures.
#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// rustls client config: the bundled webpki roots (same as the WebSocket
/// client), or no certificate verification when `insecure`.
pub(super) fn tls_config(insecure: bool) -> Result<Arc<rustls::ClientConfig>> {
    // ring is the only provider built in; same one tokio-tungstenite uses.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let cfg = if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    Ok(Arc::new(cfg))
}

async fn open(u: &Url, insecure: bool) -> Result<Box<dyn Conn>> {
    let host = u.host.trim_start_matches('[').trim_end_matches(']');
    let tcp = TcpStream::connect((host, u.port))
        .await
        .with_context(|| format!("connect to {}:{}", u.host, u.port))?;
    if !u.https {
        return Ok(Box::new(tcp));
    }
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| anyhow!("invalid host name {host}"))?;
    let connector = TlsConnector::from(tls_config(insecure)?);
    let tls = match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, connector.connect(name, tcp)).await
    {
        Err(_) => bail!("TLS handshake timed out after {TLS_HANDSHAKE_TIMEOUT:?}"),
        Ok(r) => r.context("TLS handshake")?,
    };
    Ok(Box::new(tls))
}

/// `https://` rewritten to `http://`. An omitted port becomes 80; a port
/// written in the URL, including `:443`, is kept. `None` when `url` is not https.
fn http_downgrade(url: &str) -> Option<String> {
    let u = parse_url(url).ok()?;
    if !u.https {
        return None;
    }
    let port = if port_is_explicit(url) { u.port } else { 80 };
    Some(format!("http://{}:{port}{}", u.host, u.path))
}

/// Whether the authority includes a port. `parse_url` stores 443 for both
/// `https://host` and `https://host:443`.
fn port_is_explicit(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if let Some((_, tail)) = authority.split_once(']') {
        return tail.starts_with(':');
    }
    authority.contains(':')
}

/// Connect or TLS failures are worth one plain-HTTP retry. Policy errors
/// (wrong host, bad redirect) are not.
fn transport_failure(err: &anyhow::Error) -> bool {
    let s = format!("{err:#}");
    s.contains("connect to ") || s.contains("TLS handshake")
}

struct TrackWrite<W> {
    inner: W,
    written: u64,
}

impl<W: Write> Write for TrackWrite<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Download `url`. `http://` and `https://` are both allowed; every hop's
/// host must be `src.host`. An `https://` URL that fails before any body
/// bytes (TCP connect or TLS handshake) is retried once over `http://`.
/// Returns the byte count. Streams via `hasher` and writes to `dest`;
/// `progress(bytes, total)` is called as the body arrives.
pub async fn download<W: Write>(
    url: &str,
    expected_size: u64,
    dest: W,
    hasher: &mut sha2::Sha256,
    src: &Source,
    progress: &mut (dyn FnMut(u64, u64) + Send),
) -> Result<u64> {
    let mut tracked = TrackWrite {
        inner: dest,
        written: 0,
    };
    let first = download_once(url, expected_size, &mut tracked, hasher, src, progress).await;
    let written = tracked.written;
    match first {
        Ok(n) => Ok(n),
        Err(e) if written == 0 && transport_failure(&e) => {
            let Some(fallback) = http_downgrade(url) else {
                return Err(e);
            };
            tracing::warn!("https download failed ({e:#}); retrying over http");
            download_once(
                &fallback,
                expected_size,
                &mut tracked.inner,
                hasher,
                src,
                progress,
            )
            .await
            .with_context(|| format!("https download failed: {e:#}"))
        }
        Err(e) => Err(e),
    }
}

async fn download_once<W: Write>(
    url: &str,
    expected_size: u64,
    mut dest: W,
    hasher: &mut sha2::Sha256,
    src: &Source,
    progress: &mut (dyn FnMut(u64, u64) + Send),
) -> Result<u64> {
    let host = src.host.as_str();
    let mut url = url.to_string();
    for redirect_count in 0..=MAX_REDIRECTS {
        let u = parse_url(&url)?;
        if normalize_host(&u.host) != host {
            bail!("host {} does not match server host {host}", u.host);
        }
        let mut conn = open(&u, src.insecure).await?;
        conn.write_all(
            format!(
                "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                u.path, u.host
            )
            .as_bytes(),
        )
        .await?;
        let (status, location, cl, leftover) = read_headers(&mut conn).await?;
        if status == 200 {
            if cl != Some(expected_size) {
                bail!("Content-Length mismatch: expected {expected_size}, got {cl:?}");
            }
            return read_body(
                &mut conn,
                expected_size,
                &leftover,
                &mut dest,
                hasher,
                progress,
            )
            .await;
        } else if (301..=308).contains(&status) {
            if redirect_count >= MAX_REDIRECTS {
                bail!("too many redirects (>{MAX_REDIRECTS})");
            }
            let Some(loc) = location else {
                bail!("redirect {status} without Location header");
            };
            url = if loc.starts_with('/') {
                let scheme = if u.https { "https" } else { "http" };
                format!("{scheme}://{}:{}{loc}", u.host, u.port)
            } else {
                loc
            };
        } else {
            bail!("HTTP {status}");
        }
    }
    unreachable!()
}

async fn read_headers(
    conn: &mut Box<dyn Conn>,
) -> Result<(u16, Option<String>, Option<u64>, Vec<u8>)> {
    let mut buf = vec![0u8; MAX_HEADER_SIZE];
    let mut pos = 0;
    while pos < MAX_HEADER_SIZE {
        let n = conn.read(&mut buf[pos..]).await?;
        if n == 0 {
            bail!("connection closed before headers complete");
        }
        pos += n;
        if buf[..pos].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let term = buf[..pos]
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("headers too large (>{MAX_HEADER_SIZE})"))?;
    let leftover = buf[term + 4..pos].to_vec();
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    resp.parse(&buf[..pos])?;
    let status = resp.code.ok_or_else(|| anyhow!("no status code"))?;
    let mut location = None;
    let mut cl = None;
    for h in resp.headers.iter() {
        let name = h.name.to_ascii_lowercase();
        let v = String::from_utf8_lossy(h.value);
        if name == "location" {
            location = Some(v.to_string());
        } else if name == "content-length" {
            cl = Some(v.parse::<u64>().context("invalid Content-Length")?);
        } else if name == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
            bail!("chunked encoding not supported");
        }
    }
    Ok((status, location, cl, leftover))
}

async fn read_body<W: Write>(
    conn: &mut Box<dyn Conn>,
    expected: u64,
    leftover: &[u8],
    dest: &mut W,
    hasher: &mut sha2::Sha256,
    progress: &mut (dyn FnMut(u64, u64) + Send),
) -> Result<u64> {
    let mut total = leftover.len() as u64;
    if total > expected {
        bail!("body already larger than Content-Length {expected}");
    }
    dest.write_all(leftover)?;
    hasher.update(leftover);
    progress(total, expected);
    let mut buf = vec![0u8; 8192];
    while total < expected {
        let want = ((expected - total) as usize).min(buf.len());
        let n = conn.read(&mut buf[..want]).await?;
        if n == 0 {
            bail!("connection closed after {total} bytes, expected {expected}");
        }
        dest.write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
        total += n as u64;
        progress(total, expected);
    }
    // Many servers close TLS without close_notify; only extra data is an error.
    if matches!(conn.read(&mut buf[..1]).await, Ok(n) if n > 0) {
        bail!("body larger than Content-Length {expected}");
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use tokio::net::TcpListener;

    const BODY: &[u8] = b"new portguard binary";

    /// HTTPS server on 127.0.0.1 with a self-signed certificate that serves
    /// `BODY` once. The task ends when the client goes away.
    async fn self_signed_server() -> (u16, tokio::task::JoinHandle<()>) {
        let cert =
            CertificateDer::from_pem_slice(include_bytes!("../../tests/fixtures/self-signed.crt"))
                .unwrap();
        let key =
            PrivateKeyDer::from_pem_slice(include_bytes!("../../tests/fixtures/self-signed.key"))
                .unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                return;
            };
            let mut buf = vec![0u8; 1024];
            let _ = tls.read(&mut buf).await.unwrap();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                BODY.len()
            );
            tls.write_all(head.as_bytes()).await.unwrap();
            tls.write_all(BODY).await.unwrap();
            let _ = tls.shutdown().await;
        });
        (port, task)
    }

    async fn fetch(port: u16, insecure: bool) -> Result<Vec<u8>> {
        let src = Source {
            host: "127.0.0.1".into(),
            insecure,
        };
        let mut out = Vec::new();
        let mut hasher = sha2::Sha256::new();
        download(
            &format!("https://127.0.0.1:{port}/pg"),
            BODY.len() as u64,
            &mut out,
            &mut hasher,
            &src,
            &mut |_, _| {},
        )
        .await?;
        Ok(out)
    }

    #[tokio::test]
    async fn self_signed_certificate_is_rejected_by_default() {
        let (port, task) = self_signed_server().await;
        let err = fetch(port, false).await.unwrap_err();
        assert!(format!("{err:#}").contains("TLS handshake"), "{err:#}");
        task.await.unwrap();
    }

    #[tokio::test]
    async fn insecure_accepts_self_signed_certificate() {
        let (port, task) = self_signed_server().await;
        assert_eq!(fetch(port, true).await.unwrap(), BODY);
        task.await.unwrap();
    }

    #[test]
    fn source_follows_server_config() {
        let server = crate::types::ServerConfig {
            url: "wss://PG.example.com:8443/ws".into(),
            insecure: true,
        };
        let src = Source::new(&server);
        assert_eq!(src.host, "pg.example.com");
        assert!(src.insecure);
    }

    #[test]
    fn http_downgrade_rewrites_scheme_and_default_port() {
        assert_eq!(
            http_downgrade("https://pg.example.com/a/b?t=1").unwrap(),
            "http://pg.example.com:80/a/b?t=1"
        );
        assert_eq!(
            http_downgrade("https://pg.example.com:8443/a").unwrap(),
            "http://pg.example.com:8443/a"
        );
        assert_eq!(
            http_downgrade("https://pg.example.com:443/a").unwrap(),
            "http://pg.example.com:443/a"
        );
        assert!(http_downgrade("http://pg.example.com/a").is_none());
    }

    async fn plain_http_server(conns: usize) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            for _ in 0..conns {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 1024];
                let n = match stream.read(&mut buf).await {
                    Ok(n) => n,
                    Err(_) => continue,
                };
                if !buf[..n].starts_with(b"GET ") {
                    continue;
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    BODY.len()
                );
                stream.write_all(head.as_bytes()).await.unwrap();
                stream.write_all(BODY).await.unwrap();
                return;
            }
            panic!("no HTTP GET arrived");
        });
        (port, task)
    }

    #[tokio::test]
    async fn http_url_downloads_when_session_is_wss() {
        let (port, task) = plain_http_server(1).await;
        let src = Source::new(&crate::types::ServerConfig {
            url: format!("wss://127.0.0.1:{port}/ws"),
            insecure: false,
        });
        let mut out = Vec::new();
        let mut hasher = sha2::Sha256::new();
        download(
            &format!("http://127.0.0.1:{port}/pg"),
            BODY.len() as u64,
            &mut out,
            &mut hasher,
            &src,
            &mut |_, _| {},
        )
        .await
        .unwrap();
        assert_eq!(out, BODY);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn https_download_falls_back_to_http() {
        // First connection is a TLS ClientHello; the next GET is plain HTTP.
        let (port, task) = plain_http_server(2).await;
        let src = Source {
            host: "127.0.0.1".into(),
            insecure: false,
        };
        let mut out = Vec::new();
        let mut hasher = sha2::Sha256::new();
        download(
            &format!("https://127.0.0.1:{port}/pg"),
            BODY.len() as u64,
            &mut out,
            &mut hasher,
            &src,
            &mut |_, _| {},
        )
        .await
        .unwrap();
        assert_eq!(out, BODY);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn stalled_tls_handshake_falls_back_to_http() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            // Accept and hold the TLS socket. A plain HTTP server does this
            // while it waits for a request that the ClientHello never finishes.
            let (hold, _) = listener.accept().await.unwrap();
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 1024];
            let n = stream.read(&mut buf).await.unwrap();
            assert!(buf[..n].starts_with(b"GET "));
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                BODY.len()
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(BODY).await.unwrap();
            drop(hold);
        });
        let src = Source {
            host: "127.0.0.1".into(),
            insecure: false,
        };
        let mut out = Vec::new();
        let mut hasher = sha2::Sha256::new();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            download(
                &format!("https://127.0.0.1:{port}/pg"),
                BODY.len() as u64,
                &mut out,
                &mut hasher,
                &src,
                &mut |_, _| {},
            ),
        )
        .await;
        let n = result.expect("handshake stall consumed the download budget");
        assert_eq!(n.unwrap(), BODY.len() as u64);
        assert_eq!(out, BODY);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn host_mismatch_is_not_retried_over_http() {
        let src = Source {
            host: "pg.example.com".into(),
            insecure: false,
        };
        let err = download(
            "https://127.0.0.1:9/pg",
            1,
            &mut Vec::new(),
            &mut sha2::Sha256::new(),
            &src,
            &mut |_, _| {},
        )
        .await
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("does not match"), "{msg}");
        assert!(!msg.to_ascii_lowercase().contains("http://"), "{msg}");
    }
}
