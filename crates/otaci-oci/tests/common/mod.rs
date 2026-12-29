use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use otaci_core::{
    Descriptor, FirmwareManifest, ImageIndex, OCI_IMAGE_INDEX_MEDIA_TYPE,
    OCI_IMAGE_MANIFEST_MEDIA_TYPE, sha256_digest,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug, Clone)]
pub enum AuthMode {
    None,
    BearerAnonymous,
    BearerBasic { username: String, password: String },
}

#[derive(Debug, Clone)]
pub struct StoredManifest {
    media_type: String,
    body: Vec<u8>,
    digest: String,
}

#[derive(Debug, Default)]
pub struct RegistryState {
    pub native_referrers: bool,
    pub auth_mode: Option<AuthMode>,
    pub blobs: HashMap<String, Vec<u8>>,
    pub uploads: HashMap<String, Vec<u8>>,
    pub manifests: HashMap<(String, String), StoredManifest>,
    pub referrers: HashMap<(String, String), Vec<Descriptor>>,
    pub upload_posts: usize,
    pub next_upload_id: usize,
}

pub struct MockRegistry {
    pub addr: SocketAddr,
    pub state: Arc<Mutex<RegistryState>>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for MockRegistry {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl MockRegistry {
    pub async fn start(native_referrers: bool, auth_mode: AuthMode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(RegistryState {
            native_referrers,
            auth_mode: Some(auth_mode),
            ..Default::default()
        }));

        let st = Arc::clone(&state);
        let handle = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st = Arc::clone(&st);
                tokio::spawn(async move {
                    handle_conn(stream, st, addr).await;
                });
            }
        });

        Self {
            addr,
            state,
            handle,
        }
    }
}

struct HttpRequest {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn read_request(stream: &mut TcpStream) -> Option<HttpRequest> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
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
    }

    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let raw_target = parts.next()?;

    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => {
            let map = q
                .split('&')
                .filter(|s| !s.is_empty())
                .filter_map(|kv| kv.split_once('='))
                .map(|(k, v)| (k.to_string(), url_decode(v)))
                .collect();
            (p.to_string(), map)
        }
        None => (raw_target.to_string(), HashMap::new()),
    };

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    Some(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(val) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn write_response(
    stream: &mut TcpStream,
    status: &str,
    headers: &[(&str, String)],
    body: &[u8],
    is_head: bool,
) {
    let mut resp = format!("HTTP/1.1 {status}\r\n");
    resp.push_str(&format!("Content-Length: {}\r\n", body.len()));
    resp.push_str("Connection: close\r\n");
    for (k, v) in headers {
        resp.push_str(&format!("{k}: {v}\r\n"));
    }
    resp.push_str("\r\n");
    let _ = stream.write_all(resp.as_bytes()).await;
    if !is_head && !body.is_empty() {
        let _ = stream.write_all(body).await;
    }
    let _ = stream.flush().await;
}

const VALID_TOKEN: &str = "mock-bearer-token-12345";

async fn handle_conn(mut stream: TcpStream, state: Arc<Mutex<RegistryState>>, addr: SocketAddr) {
    let Some(req) = read_request(&mut stream).await else {
        return;
    };
    let is_head = req.method == "HEAD";

    // Token endpoint
    if req.path == "/token" {
        let auth_mode = state.lock().unwrap().auth_mode.clone().unwrap();
        match auth_mode {
            AuthMode::BearerBasic { username, password } => {
                let expected = format!(
                    "Basic {}",
                    BASE64.encode(format!("{username}:{password}"))
                );
                if req.headers.get("authorization").map(|s| s.as_str()) != Some(&expected) {
                    write_response(&mut stream, "401 Unauthorized", &[], b"bad credentials", is_head)
                        .await;
                    return;
                }
            }
            AuthMode::BearerAnonymous | AuthMode::None => {}
        }
        let body = format!(r#"{{"token":"{VALID_TOKEN}"}}"#);
        write_response(
            &mut stream,
            "200 OK",
            &[("Content-Type", "application/json".into())],
            body.as_bytes(),
            is_head,
        )
        .await;
        return;
    }

    // Auth check for /v2/*
    {
        let auth_mode = state.lock().unwrap().auth_mode.clone().unwrap();
        if matches!(
            auth_mode,
            AuthMode::BearerAnonymous | AuthMode::BearerBasic { .. }
        ) {
            let expected = format!("Bearer {VALID_TOKEN}");
            if req.headers.get("authorization").map(|s| s.as_str()) != Some(&expected) {
                let challenge = format!(
                    r#"Bearer realm="http://{addr}/token",service="mock-registry",scope="repository:acme/gateway-x1:pull,push""#
                );
                write_response(
                    &mut stream,
                    "401 Unauthorized",
                    &[("WWW-Authenticate", challenge)],
                    b"unauthorized",
                    is_head,
                )
                .await;
                return;
            }
        }
    }

    // Upload PUT: /v2/<repo>/blobs/uploads/<id>?digest=...
    if req.method == "PUT"
        && let Some((repo_part, upload_id)) = req.path.split_once("/blobs/uploads/")
        && repo_part.starts_with("/v2/")
    {
        let Some(digest) = req.query.get("digest").cloned() else {
            write_response(&mut stream, "400 Bad Request", &[], b"missing digest", false).await;
            return;
        };
        {
            let mut st = state.lock().unwrap();
            st.uploads.remove(upload_id);
            st.blobs.insert(digest.clone(), req.body);
        }
        write_response(
            &mut stream,
            "201 Created",
            &[("Docker-Content-Digest", digest)],
            b"",
            false,
        )
        .await;
        return;
    }

    // Upload POST: /v2/<repo>/blobs/uploads/
    if req.method == "POST"
        && let Some(repo_part) = req.path.strip_suffix("/blobs/uploads/")
        && repo_part.starts_with("/v2/")
    {
        let location = {
            let mut st = state.lock().unwrap();
            st.upload_posts += 1;
            st.next_upload_id += 1;
            let id = st.next_upload_id;
            st.uploads.insert(id.to_string(), Vec::new());
            format!("{repo_part}/blobs/uploads/{id}")
        };
        write_response(
            &mut stream,
            "202 Accepted",
            &[("Location", location)],
            b"",
            false,
        )
        .await;
        return;
    }

    // Blobs HEAD/GET: /v2/<repo>/blobs/<digest>
    if let Some((repo_part, digest)) = req.path.split_once("/blobs/")
        && repo_part.starts_with("/v2/")
    {
        let blob = state.lock().unwrap().blobs.get(digest).cloned();
        match blob {
            Some(bytes) => {
                if !is_head && let Some(range) = req.headers.get("range") {
                    if let Some((start, end)) = parse_byte_range(range, bytes.len()) {
                        let slice = &bytes[start..=end];
                        let content_range = format!("bytes {start}-{end}/{}", bytes.len());
                        write_response(
                            &mut stream,
                            "206 Partial Content",
                            &[
                                ("Content-Type", "application/octet-stream".into()),
                                ("Accept-Ranges", "bytes".into()),
                                ("Content-Range", content_range),
                                ("Docker-Content-Digest", digest.to_string()),
                            ],
                            slice,
                            false,
                        )
                        .await;
                    } else {
                        write_response(
                            &mut stream,
                            "416 Range Not Satisfiable",
                            &[("Content-Range", format!("bytes */{}", bytes.len()))],
                            b"",
                            false,
                        )
                        .await;
                    }
                } else {
                    write_response(
                        &mut stream,
                        "200 OK",
                        &[
                            ("Content-Type", "application/octet-stream".into()),
                            ("Accept-Ranges", "bytes".into()),
                            ("Docker-Content-Digest", digest.to_string()),
                        ],
                        &bytes,
                        is_head,
                    )
                    .await;
                }
            }
            None => {
                write_response(&mut stream, "404 Not Found", &[], b"not found", is_head).await;
            }
        }
        return;
    }

    // Referrers GET: /v2/<repo>/referrers/<digest>
    if req.method == "GET"
        && let Some((repo_part, digest)) = req.path.split_once("/referrers/")
        && let Some(repo) = repo_part.strip_prefix("/v2/")
    {
        let native_list = {
            let st = state.lock().unwrap();
            if !st.native_referrers {
                None
            } else {
                let mut list = st
                    .referrers
                    .get(&(repo.to_string(), digest.to_string()))
                    .cloned()
                    .unwrap_or_default();
                if let Some(filter) = req.query.get("artifactType") {
                    list.retain(|d| d.artifact_type.as_deref() == Some(filter.as_str()));
                }
                Some(list)
            }
        };
        let Some(list) = native_list else {
            write_response(&mut stream, "404 Not Found", &[], b"not supported", false).await;
            return;
        };
        let index = ImageIndex {
            schema_version: 2,
            media_type: Some(OCI_IMAGE_INDEX_MEDIA_TYPE.into()),
            manifests: list,
            annotations: BTreeMap::new(),
        };
        let body = serde_json::to_vec(&index).unwrap();
        write_response(
            &mut stream,
            "200 OK",
            &[("Content-Type", OCI_IMAGE_INDEX_MEDIA_TYPE.into())],
            &body,
            false,
        )
        .await;
        return;
    }

    // Manifests PUT/GET/HEAD: /v2/<repo>/manifests/<ref>
    if let Some((repo_part, reference)) = req.path.split_once("/manifests/")
        && let Some(repo) = repo_part.strip_prefix("/v2/")
    {
        if req.method == "PUT" {
            let media_type = req
                .headers
                .get("content-type")
                .cloned()
                .unwrap_or_else(|| OCI_IMAGE_MANIFEST_MEDIA_TYPE.into());
            let digest = sha256_digest(&req.body);
            let mut resp_headers = vec![("Docker-Content-Digest", digest.clone())];

            {
                let mut st = state.lock().unwrap();
                let stored = StoredManifest {
                    media_type: media_type.clone(),
                    body: req.body.clone(),
                    digest: digest.clone(),
                };
                st.manifests
                    .insert((repo.to_string(), reference.to_string()), stored.clone());
                st.manifests
                    .insert((repo.to_string(), digest.clone()), stored);

                if st.native_referrers
                    && let Ok(manifest) = serde_json::from_slice::<FirmwareManifest>(&req.body)
                    && let Some(subject) = manifest.subject
                {
                    let desc = Descriptor {
                        media_type,
                        digest: digest.clone(),
                        size: req.body.len() as u64,
                        platform: None,
                        annotations: manifest.annotations,
                        artifact_type: manifest.artifact_type,
                    };
                    st.referrers
                        .entry((repo.to_string(), subject.digest.clone()))
                        .or_default()
                        .push(desc);
                    resp_headers.push(("OCI-Subject", subject.digest));
                }
            }

            write_response(&mut stream, "201 Created", &resp_headers, b"", false).await;
            return;
        }

        let stored = state
            .lock()
            .unwrap()
            .manifests
            .get(&(repo.to_string(), reference.to_string()))
            .cloned();
        match stored {
            Some(m) => {
                write_response(
                    &mut stream,
                    "200 OK",
                    &[
                        ("Content-Type", m.media_type),
                        ("Docker-Content-Digest", m.digest),
                    ],
                    &m.body,
                    is_head,
                )
                .await;
            }
            None => {
                write_response(&mut stream, "404 Not Found", &[], b"not found", is_head).await;
            }
        }
        return;
    }

    write_response(&mut stream, "404 Not Found", &[], b"unknown route", is_head).await;
}

fn parse_byte_range(header: &str, total: usize) -> Option<(usize, usize)> {
    let spec = header.strip_prefix("bytes=")?;
    let (start_s, end_s) = spec.split_once('-')?;
    let start: usize = start_s.parse().ok()?;
    if start >= total {
        return None;
    }
    let end = if end_s.is_empty() {
        total - 1
    } else {
        end_s.parse::<usize>().ok()?.min(total - 1)
    };
    (start <= end).then_some((start, end))
}
