use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use otaci_oci::{ImageRef, OciClient};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinSet;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Ephemeral loopback HTTP Range proxy that forwards `HEAD`/`GET` + `Range` requests
/// for a single OCI blob to a private registry via `OciClient`.
pub struct RangeProxy {
    addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl RangeProxy {
    pub async fn start(
        client: OciClient,
        image: ImageRef,
        digest: String,
    ) -> Result<Self, std::io::Error> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let handle = tokio::spawn(async move {
            let mut conns: JoinSet<()> = JoinSet::new();
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    _ = conns.join_next(), if !conns.is_empty() => {}
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            break;
                        };
                        let client = client.clone();
                        let image = image.clone();
                        let digest = digest.clone();
                        conns.spawn(async move {
                            handle_conn(stream, client, image, digest).await;
                        });
                    }
                }
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });

        Ok(Self {
            addr,
            shutdown_tx: Some(shutdown_tx),
            handle: Some(handle),
        })
    }

    pub fn url(&self) -> String {
        format!("http://{}/blob", self.addr)
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for RangeProxy {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

async fn handle_conn(
    mut stream: TcpStream,
    client: OciClient,
    image: ImageRef,
    digest: String,
) {
    let Ok(Some((method, path, headers))) =
        tokio::time::timeout(HEADER_READ_TIMEOUT, read_request_head(&mut stream)).await
    else {
        return;
    };

    if path != "/blob" {
        write_error(&mut stream, 404, "Not Found").await;
        return;
    }

    let is_head = match method.as_str() {
        "HEAD" => true,
        "GET" => false,
        _ => {
            write_error(&mut stream, 405, "Method Not Allowed").await;
            return;
        }
    };

    let upstream = if is_head {
        client.head_blob(&image, &digest).await
    } else {
        let range = headers.get("range").map(String::as_str);
        client.get_blob_range(&image, &digest, range).await
    };

    let mut resp = match upstream {
        Ok(r) => r,
        Err(otaci_oci::Error::HttpStatus { status, .. }) => {
            write_error(&mut stream, status, status_reason(status)).await;
            return;
        }
        Err(_) => {
            write_error(&mut stream, 502, "Bad Gateway").await;
            return;
        }
    };

    if resp.status == 416 {
        let mut head = String::from("HTTP/1.1 416 Range Not Satisfiable\r\n");
        if let Some(ref cr) = resp.content_range {
            head.push_str(&format!("Content-Range: {cr}\r\n"));
        }
        head.push_str("Content-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = stream.write_all(head.as_bytes()).await;
        let _ = stream.flush().await;
        return;
    }

    let expected_len = resp.content_length.or_else(|| {
        if resp.status == 206 {
            resp.content_range
                .as_deref()
                .and_then(content_range_length)
        } else {
            None
        }
    });
    let chunked = !is_head && expected_len.is_none();

    let mut head = format!(
        "HTTP/1.1 {} {}\r\n",
        resp.status,
        status_reason(resp.status)
    );
    let content_type = resp
        .content_type
        .as_deref()
        .unwrap_or("application/octet-stream");
    head.push_str(&format!("Content-Type: {content_type}\r\n"));
    let accept_ranges = resp.accept_ranges.as_deref().unwrap_or("bytes");
    head.push_str(&format!("Accept-Ranges: {accept_ranges}\r\n"));
    if let Some(len) = expected_len {
        head.push_str(&format!("Content-Length: {len}\r\n"));
    } else if chunked {
        head.push_str("Transfer-Encoding: chunked\r\n");
    }
    if let Some(ref cr) = resp.content_range {
        head.push_str(&format!("Content-Range: {cr}\r\n"));
    }
    head.push_str("Connection: close\r\n\r\n");

    if stream.write_all(head.as_bytes()).await.is_err() {
        return;
    }

    if is_head {
        let _ = stream.flush().await;
        return;
    }

    let mut written: u64 = 0;
    loop {
        match resp.next_chunk().await {
            Ok(Some(chunk)) => {
                if chunk.is_empty() {
                    continue;
                }
                if chunked {
                    let prefix = format!("{:x}\r\n", chunk.len());
                    if stream.write_all(prefix.as_bytes()).await.is_err()
                        || stream.write_all(&chunk).await.is_err()
                        || stream.write_all(b"\r\n").await.is_err()
                    {
                        return;
                    }
                } else if stream.write_all(&chunk).await.is_err() {
                    return;
                }
                written += chunk.len() as u64;
            }
            Ok(None) => {
                if let Some(expected) = expected_len
                    && written != expected
                {
                    // Short upstream read: drop without clean flush so peer sees length mismatch.
                    return;
                }
                if chunked && stream.write_all(b"0\r\n\r\n").await.is_err() {
                    return;
                }
                let _ = stream.flush().await;
                return;
            }
            Err(_) => {
                // Upstream read failed mid-body: omit chunk terminator / remaining bytes so peer detects truncation.
                return;
            }
        }
    }
}

fn content_range_length(header: &str) -> Option<u64> {
    let range_spec = header.strip_prefix("bytes ")?.split('/').next()?;
    let (start_s, end_s) = range_spec.split_once('-')?;
    let start: u64 = start_s.parse().ok()?;
    let end: u64 = end_s.parse().ok()?;
    end.checked_sub(start)?.checked_add(1)
}

async fn read_request_head(
    stream: &mut TcpStream,
) -> Option<(String, String, HashMap<String, String>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return None;
        }
    }

    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let raw_target = parts.next()?;
    let path = raw_target
        .split_once('?')
        .map_or(raw_target, |(p, _)| p)
        .to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    Some((method, path, headers))
}

async fn write_error(stream: &mut TcpStream, status: u16, reason: &str) {
    let resp = format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        206 => "Partial Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        416 => "Range Not Satisfiable",
        502 => "Bad Gateway",
        _ => "Error",
    }
}

#[cfg(test)]
mod tests {
    use super::{RangeProxy, content_range_length};
    use otaci_core::sha256_digest;
    use otaci_oci::{Auth, ImageRef, OciClient};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[test]
    fn content_range_length_handles_valid_reversed_and_overflowing_bounds() {
        assert_eq!(content_range_length("bytes 0-15/100"), Some(16));
        assert_eq!(content_range_length("bytes 10-0/20"), None);
        assert_eq!(
            content_range_length(&format!("bytes 0-{}/100", u64::MAX)),
            None
        );
    }

    async fn spawn_mock_upstream(
        handler: impl Fn(String) -> Vec<u8> + Send + Sync + 'static,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = std::sync::Arc::new(handler);
        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let handler = std::sync::Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    if let Ok(n) = stream.read(&mut buf).await
                        && n > 0
                    {
                        let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                        let resp = handler(req);
                        let _ = stream.write_all(&resp).await;
                        let _ = stream.flush().await;
                    }
                });
            }
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn shutdown_cancels_open_connections_and_stops_serving() {
        let payload = b"0123456789abcdef".to_vec();
        let digest = sha256_digest(&payload);
        let (addr, upstream) = spawn_mock_upstream(move |_| {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n{}",
                payload.len(),
                String::from_utf8_lossy(&payload)
            )
            .into_bytes()
        })
        .await;

        let client = OciClient::new(Auth::Anonymous).unwrap().with_http(true);
        let image = ImageRef::parse(&format!("http://{addr}/acme/fw:v1")).unwrap();
        let proxy = RangeProxy::start(client, image, digest).await.unwrap();
        let proxy_addr = proxy.addr;

        // Open a connection and leave it idle before shutdown.
        let mut idle = TcpStream::connect(proxy_addr).await.unwrap();
        tokio::task::yield_now().await;

        proxy.shutdown().await;

        // Idle connection must be closed by shutdown, not allowed to issue new requests.
        let _ = idle
            .write_all(b"GET /blob HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await;
        let mut buf = Vec::new();
        let _ = idle.read_to_end(&mut buf).await;
        assert!(
            buf.is_empty(),
            "expected no response after shutdown, got: {}",
            String::from_utf8_lossy(&buf)
        );
        assert!(TcpStream::connect(proxy_addr).await.is_err());

        upstream.abort();
    }

    #[tokio::test]
    async fn forwards_416_with_content_range_metadata() {
        let payload = b"0123456789abcdef".to_vec();
        let digest = sha256_digest(&payload);
        let total = payload.len();
        let (addr, upstream) = spawn_mock_upstream(move |_| {
            format!(
                "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{total}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .into_bytes()
        })
        .await;

        let client = OciClient::new(Auth::Anonymous).unwrap().with_http(true);
        let image = ImageRef::parse(&format!("http://{addr}/acme/fw:v1")).unwrap();
        let proxy = RangeProxy::start(client, image, digest).await.unwrap();

        let mut conn = TcpStream::connect(proxy.addr).await.unwrap();
        conn.write_all(
            b"GET /blob HTTP/1.1\r\nHost: localhost\r\nRange: bytes=999-1010\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut raw = Vec::new();
        conn.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(text.starts_with("HTTP/1.1 416"), "unexpected response: {text}");
        assert!(
            text.contains(&format!("Content-Range: bytes */{total}\r\n")),
            "missing Content-Range header in 416 response: {text}"
        );

        proxy.shutdown().await;
        upstream.abort();
    }

    #[tokio::test]
    async fn frames_chunked_upstream_and_omits_terminator_on_truncation() {
        let digest = sha256_digest(b"any-blob");
        // Upstream sends Transfer-Encoding: chunked with a first chunk, then drops connection without 0\r\n\r\n.
        let (addr, upstream) = spawn_mock_upstream(|_| {
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n"
                .to_vec()
        })
        .await;

        let client = OciClient::new(Auth::Anonymous).unwrap().with_http(true);
        let image = ImageRef::parse(&format!("http://{addr}/acme/fw:v1")).unwrap();
        let proxy = RangeProxy::start(client, image, digest).await.unwrap();

        let mut conn = TcpStream::connect(proxy.addr).await.unwrap();
        conn.write_all(b"GET /blob HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut raw = Vec::new();
        conn.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(
            text.contains("Transfer-Encoding: chunked\r\n"),
            "expected chunked framing when upstream omits Content-Length: {text}"
        );
        assert!(
            !text.ends_with("0\r\n\r\n"),
            "truncated upstream must not emit final chunk terminator: {text}"
        );

        proxy.shutdown().await;
        upstream.abort();
    }
}
