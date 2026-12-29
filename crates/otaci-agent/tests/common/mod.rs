use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use otaci_core::{
    ANNOTATION_HARDWARE_BOARD, ANNOTATION_UPDATER, DSSE_ENVELOPE_MEDIA_TYPE, Descriptor,
    FirmwareConfig, FirmwareManifest, HardwareSpec, ImageIndex, OCI_IMAGE_INDEX_MEDIA_TYPE,
    OCI_IMAGE_MANIFEST_MEDIA_TYPE, OTACI_FIRMWARE_ARTIFACT_TYPE, OTACI_FIRMWARE_CONFIG_MEDIA_TYPE,
    Platform, ReleaseStatement, SBOM_CYCLONEDX_MEDIA_TYPE, SigningKey, StreamVerification,
    SupportMetadata, sha256_digest, sign_release,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug, Clone)]
pub struct StoredManifest {
    pub media_type: String,
    pub body: Vec<u8>,
    pub digest: String,
}

#[derive(Debug, Default)]
pub struct RegistryState {
    pub blobs: HashMap<String, Vec<u8>>,
    pub manifests: HashMap<(String, String), StoredManifest>,
    pub referrers: HashMap<(String, String), Vec<Descriptor>>,
    pub blob_gets: usize,
    pub blob_full_gets: HashMap<String, usize>,
    pub blob_range_gets: HashMap<String, usize>,
    pub blob_heads: HashMap<String, usize>,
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
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(RegistryState::default()));

        let st = Arc::clone(&state);
        let handle = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st = Arc::clone(&st);
                tokio::spawn(async move {
                    handle_conn(stream, st).await;
                });
            }
        });

        Self {
            addr,
            state,
            handle,
        }
    }

    pub fn seed_release(
        &self,
        repo: &str,
        tag: &str,
        version: &str,
        security_version: u64,
        signing_key: &SigningKey,
        key_id: &str,
    ) -> (Vec<u8>, String) {
        self.seed_release_with_stream(
            repo,
            tag,
            version,
            security_version,
            signing_key,
            key_id,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn seed_release_with_stream(
        &self,
        repo: &str,
        tag: &str,
        version: &str,
        security_version: u64,
        signing_key: &SigningKey,
        key_id: &str,
        stream_verification: Option<StreamVerification>,
    ) -> (Vec<u8>, String) {
        let fw_bytes = format!("OTACI-AGENT-BUNDLE-{version}-sec-{security_version}").into_bytes();
        let fw_digest = sha256_digest(&fw_bytes);

        let config = FirmwareConfig {
            schema_version: 1,
            version: version.into(),
            security_version,
            hardware: HardwareSpec {
                board: "raspberrypi4-64".into(),
                revisions: vec!["1.2".into()],
            },
            updater: "rauc".into(),
            support: Some(SupportMetadata {
                until: "2031-12-31".into(),
                security_contact: "mailto:security@acme-iot.example".into(),
            }),
            stream_verification,
        };
        let cfg_bytes = serde_json::to_vec(&config).unwrap();
        let cfg_digest = sha256_digest(&cfg_bytes);

        let fw_manifest = FirmwareManifest {
            schema_version: 2,
            media_type: Some(OCI_IMAGE_MANIFEST_MEDIA_TYPE.into()),
            artifact_type: Some(OTACI_FIRMWARE_ARTIFACT_TYPE.into()),
            config: Descriptor {
                media_type: OTACI_FIRMWARE_CONFIG_MEDIA_TYPE.into(),
                digest: cfg_digest.clone(),
                size: cfg_bytes.len() as u64,
                platform: None,
                annotations: BTreeMap::new(),
                artifact_type: None,
            },
            layers: vec![Descriptor {
                media_type: "application/vnd.rauc.bundle".into(),
                digest: fw_digest.clone(),
                size: fw_bytes.len() as u64,
                platform: None,
                annotations: BTreeMap::new(),
                artifact_type: None,
            }],
            subject: None,
            annotations: BTreeMap::new(),
        };
        let fw_manifest_bytes = serde_json::to_vec(&fw_manifest).unwrap();
        let fw_manifest_digest = sha256_digest(&fw_manifest_bytes);

        let mut idx_annotations = BTreeMap::new();
        idx_annotations.insert(ANNOTATION_HARDWARE_BOARD.into(), "raspberrypi4-64".into());
        idx_annotations.insert(ANNOTATION_UPDATER.into(), "rauc".into());
        let index = ImageIndex {
            schema_version: 2,
            media_type: Some(OCI_IMAGE_INDEX_MEDIA_TYPE.into()),
            manifests: vec![Descriptor {
                media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.into(),
                digest: fw_manifest_digest.clone(),
                size: fw_manifest_bytes.len() as u64,
                platform: Some(Platform {
                    os: "linux".into(),
                    architecture: "arm64".into(),
                    variant: None,
                }),
                annotations: idx_annotations,
                artifact_type: None,
            }],
            annotations: BTreeMap::new(),
        };
        let index_bytes = serde_json::to_vec(&index).unwrap();
        let index_digest = sha256_digest(&index_bytes);

        let empty_cfg = b"{}".to_vec();
        let empty_cfg_digest = sha256_digest(&empty_cfg);
        let empty_cfg_desc = Descriptor {
            media_type: "application/vnd.oci.empty.v1+json".into(),
            digest: empty_cfg_digest.clone(),
            size: empty_cfg.len() as u64,
            platform: None,
            annotations: BTreeMap::new(),
            artifact_type: None,
        };
        let subject = Descriptor {
            media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.into(),
            digest: fw_manifest_digest.clone(),
            size: fw_manifest_bytes.len() as u64,
            platform: None,
            annotations: BTreeMap::new(),
            artifact_type: None,
        };

        let sbom_bytes = br#"{"bomFormat":"CycloneDX","specVersion":"1.5"}"#.to_vec();
        let sbom_digest = sha256_digest(&sbom_bytes);
        let sbom_manifest = FirmwareManifest {
            schema_version: 2,
            media_type: Some(OCI_IMAGE_MANIFEST_MEDIA_TYPE.into()),
            artifact_type: Some(SBOM_CYCLONEDX_MEDIA_TYPE.into()),
            config: empty_cfg_desc.clone(),
            layers: vec![Descriptor {
                media_type: SBOM_CYCLONEDX_MEDIA_TYPE.into(),
                digest: sbom_digest.clone(),
                size: sbom_bytes.len() as u64,
                platform: None,
                annotations: BTreeMap::new(),
                artifact_type: None,
            }],
            subject: Some(subject.clone()),
            annotations: BTreeMap::new(),
        };
        let sbom_manifest_bytes = serde_json::to_vec(&sbom_manifest).unwrap();
        let sbom_manifest_digest = sha256_digest(&sbom_manifest_bytes);

        let stmt = ReleaseStatement {
            schema_version: 1,
            subject_digest: fw_manifest_digest.clone(),
            sbom_digest: sbom_digest.clone(),
            signed_at: "2026-12-26T19:00:00Z".into(),
            expires_at: None,
        };
        let env = sign_release(&stmt, key_id, signing_key).unwrap();
        let env_bytes = serde_json::to_vec(&env).unwrap();
        let env_digest = sha256_digest(&env_bytes);
        let dsse_manifest = FirmwareManifest {
            schema_version: 2,
            media_type: Some(OCI_IMAGE_MANIFEST_MEDIA_TYPE.into()),
            artifact_type: Some(DSSE_ENVELOPE_MEDIA_TYPE.into()),
            config: empty_cfg_desc,
            layers: vec![Descriptor {
                media_type: DSSE_ENVELOPE_MEDIA_TYPE.into(),
                digest: env_digest.clone(),
                size: env_bytes.len() as u64,
                platform: None,
                annotations: BTreeMap::new(),
                artifact_type: None,
            }],
            subject: Some(subject),
            annotations: BTreeMap::new(),
        };
        let dsse_manifest_bytes = serde_json::to_vec(&dsse_manifest).unwrap();
        let dsse_manifest_digest = sha256_digest(&dsse_manifest_bytes);

        let mut st = self.state.lock().unwrap();
        st.blobs.insert(fw_digest.clone(), fw_bytes.clone());
        st.blobs.insert(cfg_digest, cfg_bytes);
        st.blobs.insert(empty_cfg_digest, empty_cfg);
        st.blobs.insert(sbom_digest, sbom_bytes);
        st.blobs.insert(env_digest, env_bytes);

        let put_m = |st: &mut RegistryState, key: String, mt: &str, body: Vec<u8>, dig: String| {
            let m = StoredManifest {
                media_type: mt.into(),
                body,
                digest: dig.clone(),
            };
            st.manifests.insert((repo.to_string(), key), m.clone());
            st.manifests.insert((repo.to_string(), dig), m);
        };

        put_m(
            &mut st,
            fw_manifest_digest.clone(),
            OCI_IMAGE_MANIFEST_MEDIA_TYPE,
            fw_manifest_bytes,
            fw_manifest_digest.clone(),
        );
        put_m(
            &mut st,
            tag.to_string(),
            OCI_IMAGE_INDEX_MEDIA_TYPE,
            index_bytes,
            index_digest,
        );
        put_m(
            &mut st,
            sbom_manifest_digest.clone(),
            OCI_IMAGE_MANIFEST_MEDIA_TYPE,
            sbom_manifest_bytes.clone(),
            sbom_manifest_digest.clone(),
        );
        put_m(
            &mut st,
            dsse_manifest_digest.clone(),
            OCI_IMAGE_MANIFEST_MEDIA_TYPE,
            dsse_manifest_bytes.clone(),
            dsse_manifest_digest.clone(),
        );

        st.referrers.insert(
            (repo.to_string(), fw_manifest_digest),
            vec![
                Descriptor {
                    media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.into(),
                    digest: sbom_manifest_digest,
                    size: sbom_manifest_bytes.len() as u64,
                    platform: None,
                    annotations: BTreeMap::new(),
                    artifact_type: Some(SBOM_CYCLONEDX_MEDIA_TYPE.into()),
                },
                Descriptor {
                    media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.into(),
                    digest: dsse_manifest_digest,
                    size: dsse_manifest_bytes.len() as u64,
                    platform: None,
                    annotations: BTreeMap::new(),
                    artifact_type: Some(DSSE_ENVELOPE_MEDIA_TYPE.into()),
                },
            ],
        );

        (fw_bytes, fw_digest)
    }
}

struct HttpRequest {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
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

    Some(HttpRequest {
        method,
        path,
        query,
        headers,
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

async fn handle_conn(mut stream: TcpStream, state: Arc<Mutex<RegistryState>>) {
    let Some(req) = read_request(&mut stream).await else {
        return;
    };
    let is_head = req.method == "HEAD";

    if let Some((repo_part, digest)) = req.path.split_once("/blobs/")
        && repo_part.starts_with("/v2/")
    {
        let has_range = !is_head && req.headers.contains_key("range");
        let blob = {
            let mut st = state.lock().unwrap();
            if is_head {
                *st.blob_heads.entry(digest.to_string()).or_default() += 1;
            } else {
                st.blob_gets += 1;
                if has_range {
                    *st.blob_range_gets.entry(digest.to_string()).or_default() += 1;
                } else {
                    *st.blob_full_gets.entry(digest.to_string()).or_default() += 1;
                }
            }
            st.blobs.get(digest).cloned()
        };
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

    if req.method == "GET"
        && let Some((repo_part, digest)) = req.path.split_once("/referrers/")
        && let Some(repo) = repo_part.strip_prefix("/v2/")
    {
        let mut list = state
            .lock()
            .unwrap()
            .referrers
            .get(&(repo.to_string(), digest.to_string()))
            .cloned()
            .unwrap_or_default();
        if let Some(filter) = req.query.get("artifactType") {
            list.retain(|d| d.artifact_type.as_deref() == Some(filter.as_str()));
        }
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

    if let Some((repo_part, reference)) = req.path.split_once("/manifests/")
        && let Some(repo) = repo_part.strip_prefix("/v2/")
    {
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
