use std::collections::HashMap;
use std::net::SocketAddr;

use otaci_oci::{ImageRef, OciClient};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const MAX_HEADER_BYTES: usize = 16 * 1024;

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
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            break;
                        };
                        let client = client.clone();
                        let image = image.clone();
                        let digest = digest.clone();
                        tokio::spawn(async move {
                            handle_conn(stream, client, image, digest).await;
                        });
                    }
                }
            }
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
    let Some((method, path, headers)) = read_request_head(&mut stream).await else {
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
    if let Some(len) = resp.content_length {
        head.push_str(&format!("Content-Length: {len}\r\n"));
    }
    if let Some(ref cr) = resp.content_range {
        head.push_str(&format!("Content-Range: {cr}\r\n"));
    }
    head.push_str("Connection: close\r\n\r\n");

    if stream.write_all(head.as_bytes()).await.is_err() {
        return;
    }

    if !is_head {
        while let Ok(Some(chunk)) = resp.next_chunk().await {
            if stream.write_all(&chunk).await.is_err() {
                return;
            }
        }
    }
    let _ = stream.flush().await;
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
