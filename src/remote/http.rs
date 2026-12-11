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

/// rustls config with the bundled webpki roots (same as the WebSocket client).
fn tls_config() -> Result<Arc<rustls::ClientConfig>> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

async fn open(u: &Url) -> Result<Box<dyn Conn>> {
    let host = u.host.trim_start_matches('[').trim_end_matches(']');
    let tcp = TcpStream::connect((host, u.port))
        .await
        .with_context(|| format!("connect to {}:{}", u.host, u.port))?;
    if !u.https {
        return Ok(Box::new(tcp));
    }
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| anyhow!("invalid host name {host}"))?;
    let tls = TlsConnector::from(tls_config()?)
        .connect(name, tcp)
        .await
        .context("TLS handshake")?;
    Ok(Box::new(tls))
}

/// Download `url`, rejecting `http://` unless `allow_http` (session over `ws://`)
/// and any hop whose host is not `host` (the `server.url` host).
/// Returns the byte count. Streams via `hasher` and writes to `dest`;
/// `progress(bytes, total)` is called as the body arrives.
pub async fn download<W: Write>(
    url: &str,
    expected_size: u64,
    mut dest: W,
    hasher: &mut sha2::Sha256,
    allow_http: bool,
    host: &str,
    progress: &mut (dyn FnMut(u64, u64) + Send),
) -> Result<u64> {
    let mut url = url.to_string();
    for redirect_count in 0..=MAX_REDIRECTS {
        let u = parse_url(&url)?;
        if !u.https && !allow_http {
            bail!("http:// not allowed; use https://");
        }
        if normalize_host(&u.host) != host {
            bail!("host {} does not match server host {host}", u.host);
        }
        let mut conn = open(&u).await?;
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
