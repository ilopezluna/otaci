use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::sync::{Arc, Mutex};

use otaci_core::{
    Descriptor, FirmwareManifest, ImageIndex, OCI_IMAGE_INDEX_MEDIA_TYPE,
    OCI_IMAGE_MANIFEST_MEDIA_TYPE, Sha256Verifier, is_valid_sha256_digest, sha256_digest,
};
use reqwest::header::{
    ACCEPT, ACCEPT_RANGES, AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, LOCATION,
    RANGE, WWW_AUTHENTICATE,
};
use reqwest::{Client, RequestBuilder, Response, StatusCode};

use crate::auth::{Auth, Challenge, TokenResponse, parse_www_authenticate};
use crate::{Error, ImageRef, Reference};

const MANIFEST_ACCEPT: &str = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json";

pub struct BlobResponse {
    pub status: u16,
    pub content_length: Option<u64>,
    pub content_range: Option<String>,
    pub accept_ranges: Option<String>,
    pub content_type: Option<String>,
    resp: Response,
}

impl BlobResponse {
    fn from_response(resp: Response) -> Self {
        let status = resp.status().as_u16();
        let header_str = |name| {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        let content_length = header_str(CONTENT_LENGTH).and_then(|v| v.parse::<u64>().ok());
        let content_range = header_str(CONTENT_RANGE);
        let accept_ranges = header_str(ACCEPT_RANGES);
        let content_type = header_str(CONTENT_TYPE);
        Self {
            status,
            content_length,
            content_range,
            accept_ranges,
            content_type,
            resp,
        }
    }

    pub async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, Error> {
        Ok(self.resp.chunk().await?.map(|b| b.to_vec()))
    }

    pub async fn bytes(self) -> Result<Vec<u8>, Error> {
        Ok(self.resp.bytes().await?.to_vec())
    }
}

#[derive(Clone)]
pub struct OciClient {
    http: Client,
    auth: Auth,
    plain_http: bool,
    tokens: Arc<Mutex<HashMap<String, String>>>,
}

impl OciClient {
    pub fn new(auth: Auth) -> Result<Self, Error> {
        let http = Client::builder().build()?;
        Ok(Self {
            http,
            auth,
            plain_http: false,
            tokens: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Force plain `http://` for local test registries.
    pub fn with_http(mut self, plain_http: bool) -> Self {
        self.plain_http = plain_http;
        self
    }

    fn token_key(image: &ImageRef) -> String {
        format!("{}/{}", image.registry, image.repository)
    }

    fn cached_token(&self, key: &str) -> Option<String> {
        self.tokens.lock().unwrap().get(key).cloned()
    }

    fn store_token(&self, key: String, token: String) {
        self.tokens.lock().unwrap().insert(key, token);
    }

    async fn exchange_bearer_token(
        &self,
        realm: &str,
        service: Option<&str>,
        scope: Option<&str>,
    ) -> Result<String, Error> {
        let mut req = self.http.get(realm);
        let mut params: Vec<(&str, &str)> = Vec::new();
        if let Some(s) = service {
            params.push(("service", s));
        }
        if let Some(sc) = scope {
            params.push(("scope", sc));
        }
        if !params.is_empty() {
            req = req.query(&params);
        }
        if let Auth::Basic { username, password } = &self.auth {
            req = req.basic_auth(username, Some(password));
        }

        let resp = req.send().await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(Error::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }
        let parsed: TokenResponse = resp.json().await?;
        parsed
            .into_token()
            .ok_or_else(|| Error::InvalidAuthChallenge("token response missing token field".into()))
    }

    async fn send_with_auth<F>(&self, image: &ImageRef, build: F) -> Result<Response, Error>
    where
        F: Fn(&Client) -> RequestBuilder,
    {
        let key = Self::token_key(image);
        let mut req = build(&self.http);
        if let Some(tok) = self.cached_token(&key) {
            req = req.header(AUTHORIZATION, format!("Bearer {tok}"));
        }

        let resp = req.send().await?;
        if resp.status() != StatusCode::UNAUTHORIZED {
            return Ok(resp);
        }

        let Some(www_auth) = resp
            .headers()
            .get(WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
        else {
            return Ok(resp);
        };

        match parse_www_authenticate(&www_auth)? {
            Challenge::Bearer {
                realm,
                service,
                scope,
            } => {
                let token = self
                    .exchange_bearer_token(&realm, service.as_deref(), scope.as_deref())
                    .await?;
                self.store_token(key, token.clone());
                let retry = build(&self.http).header(AUTHORIZATION, format!("Bearer {token}"));
                Ok(retry.send().await?)
            }
            Challenge::Basic => {
                if let Auth::Basic { username, password } = &self.auth {
                    let retry = build(&self.http).basic_auth(username, Some(password));
                    Ok(retry.send().await?)
                } else {
                    Ok(resp)
                }
            }
        }
    }

    /// `HEAD /v2/<repo>/manifests/<ref>` returning `Docker-Content-Digest`.
    pub async fn head_manifest(&self, image: &ImageRef) -> Result<String, Error> {
        let url = format!(
            "{}/v2/{}/manifests/{}",
            image.base_url(self.plain_http),
            image.repository,
            image.reference.as_str()
        );
        let resp = self
            .send_with_auth(image, |c| c.head(&url).header(ACCEPT, MANIFEST_ACCEPT))
            .await?;
        ensure_success(&resp)?;

        let digest = resp
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .ok_or(Error::MissingHeader("Docker-Content-Digest"))?
            .to_string();
        if !is_valid_sha256_digest(&digest) {
            return Err(Error::Core(otaci_core::Error::InvalidDigest(digest)));
        }
        Ok(digest)
    }

    /// `GET /v2/<repo>/manifests/<ref>` verifying body SHA-256 against the expected digest.
    pub async fn get_manifest(&self, image: &ImageRef) -> Result<(String, Vec<u8>), Error> {
        let url = format!(
            "{}/v2/{}/manifests/{}",
            image.base_url(self.plain_http),
            image.repository,
            image.reference.as_str()
        );
        let resp = self
            .send_with_auth(image, |c| c.get(&url).header(ACCEPT, MANIFEST_ACCEPT))
            .await?;
        let resp = ensure_success_with_body(resp).await?;

        let header_digest = resp
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);

        let bytes = resp.bytes().await?.to_vec();
        let actual = sha256_digest(&bytes);

        let expected = match &image.reference {
            Reference::Digest(d) => Some(d.as_str()),
            Reference::Tag(_) => header_digest.as_deref(),
        };
        if let Some(exp) = expected
            && actual != exp
        {
            return Err(Error::Core(otaci_core::Error::DigestMismatch {
                expected: exp.to_string(),
                actual,
            }));
        }

        Ok((actual, bytes))
    }

    /// Query OCI 1.1 Referrers API, falling back to the `sha256-<hex>` tag schema on `404`.
    pub async fn get_referrers(
        &self,
        image: &ImageRef,
        subject_digest: &str,
        artifact_type: Option<&str>,
    ) -> Result<Vec<Descriptor>, Error> {
        if !is_valid_sha256_digest(subject_digest) {
            return Err(Error::Core(otaci_core::Error::InvalidDigest(
                subject_digest.to_string(),
            )));
        }

        let url = format!(
            "{}/v2/{}/referrers/{}",
            image.base_url(self.plain_http),
            image.repository,
            subject_digest
        );
        let resp = self
            .send_with_auth(image, |c| {
                let req = c.get(&url).header(ACCEPT, OCI_IMAGE_INDEX_MEDIA_TYPE);
                match artifact_type {
                    Some(at) => req.query(&[("artifactType", at)]),
                    None => req,
                }
            })
            .await?;

        let index: ImageIndex = if resp.status() == StatusCode::NOT_FOUND {
            let fallback_tag = subject_digest.replacen(':', "-", 1);
            let fallback_url = format!(
                "{}/v2/{}/manifests/{}",
                image.base_url(self.plain_http),
                image.repository,
                fallback_tag
            );
            let fb = self
                .send_with_auth(image, |c| {
                    c.get(&fallback_url).header(ACCEPT, OCI_IMAGE_INDEX_MEDIA_TYPE)
                })
                .await?;
            if fb.status() == StatusCode::NOT_FOUND {
                return Ok(Vec::new());
            }
            let fb = ensure_success_with_body(fb).await?;
            serde_json::from_slice(&fb.bytes().await?)?
        } else {
            let resp = ensure_success_with_body(resp).await?;
            serde_json::from_slice(&resp.bytes().await?)?
        };

        let mut manifests = index.manifests;
        if let Some(at) = artifact_type {
            manifests.retain(|d| d.artifact_type.as_deref() == Some(at));
        }
        Ok(manifests)
    }

    /// Stream blob chunks into `writer` while verifying SHA-256 on the fly.
    pub async fn pull_blob_streaming<W: Write>(
        &self,
        image: &ImageRef,
        digest: &str,
        writer: &mut W,
    ) -> Result<u64, Error> {
        if !is_valid_sha256_digest(digest) {
            return Err(Error::Core(otaci_core::Error::InvalidDigest(
                digest.to_string(),
            )));
        }

        let url = format!(
            "{}/v2/{}/blobs/{}",
            image.base_url(self.plain_http),
            image.repository,
            digest
        );
        let resp = self.send_with_auth(image, |c| c.get(&url)).await?;
        let mut resp = ensure_success_with_body(resp).await?;

        let mut verifier = Sha256Verifier::new();
        let mut total = 0u64;
        while let Some(chunk) = resp.chunk().await? {
            verifier.update(&chunk);
            writer.write_all(&chunk)?;
            total += chunk.len() as u64;
        }
        verifier.verify(digest)?;
        Ok(total)
    }

    /// Convenience helper to pull a small blob into memory with SHA-256 verification.
    pub async fn get_blob(&self, image: &ImageRef, digest: &str) -> Result<Vec<u8>, Error> {
        let mut buf = Vec::new();
        self.pull_blob_streaming(image, digest, &mut buf).await?;
        Ok(buf)
    }

    /// Authenticated `HEAD /v2/<repo>/blobs/<digest>` returning metadata headers.
    pub async fn head_blob(&self, image: &ImageRef, digest: &str) -> Result<BlobResponse, Error> {
        if !is_valid_sha256_digest(digest) {
            return Err(Error::Core(otaci_core::Error::InvalidDigest(
                digest.to_string(),
            )));
        }

        let url = format!(
            "{}/v2/{}/blobs/{}",
            image.base_url(self.plain_http),
            image.repository,
            digest
        );
        let resp = self.send_with_auth(image, |c| c.head(&url)).await?;
        let resp = ensure_success_with_body(resp).await?;
        Ok(BlobResponse::from_response(resp))
    }

    /// Authenticated `GET /v2/<repo>/blobs/<digest>` with optional HTTP `Range` header.
    pub async fn get_blob_range(
        &self,
        image: &ImageRef,
        digest: &str,
        range: Option<&str>,
    ) -> Result<BlobResponse, Error> {
        if !is_valid_sha256_digest(digest) {
            return Err(Error::Core(otaci_core::Error::InvalidDigest(
                digest.to_string(),
            )));
        }

        let url = format!(
            "{}/v2/{}/blobs/{}",
            image.base_url(self.plain_http),
            image.repository,
            digest
        );
        let resp = self
            .send_with_auth(image, |c| {
                let req = c.get(&url);
                match range {
                    Some(r) => req.header(RANGE, r),
                    None => req,
                }
            })
            .await?;
        let resp = if resp.status() == StatusCode::RANGE_NOT_SATISFIABLE {
            resp
        } else {
            ensure_success_with_body(resp).await?
        };
        Ok(BlobResponse::from_response(resp))
    }

    /// Push a blob if absent (`HEAD` check first, then `POST` + `PUT`).
    pub async fn push_blob(&self, image: &ImageRef, data: &[u8]) -> Result<String, Error> {
        let digest = sha256_digest(data);
        let base = image.base_url(self.plain_http);

        let head_url = format!("{base}/v2/{}/blobs/{digest}", image.repository);
        let head_resp = self.send_with_auth(image, |c| c.head(&head_url)).await?;
        if head_resp.status() == StatusCode::OK {
            return Ok(digest);
        }

        let start_url = format!("{base}/v2/{}/blobs/uploads/", image.repository);
        let start_resp = self.send_with_auth(image, |c| c.post(&start_url)).await?;
        let start_resp = ensure_success_with_body(start_resp).await?;

        let location = start_resp
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or(Error::MissingHeader("Location"))?;

        let upload_url = if location.starts_with("http://") || location.starts_with("https://") {
            location.to_string()
        } else {
            format!("{base}{location}")
        };

        let put_resp = self
            .send_with_auth(image, |c| {
                c.put(&upload_url)
                    .query(&[("digest", digest.as_str())])
                    .header(CONTENT_TYPE, "application/octet-stream")
                    .body(data.to_vec())
            })
            .await?;
        let _ = ensure_success_with_body(put_resp).await?;
        Ok(digest)
    }

    async fn push_manifest_raw(
        &self,
        image: &ImageRef,
        media_type: &str,
        body: &[u8],
    ) -> Result<(String, bool), Error> {
        let url = format!(
            "{}/v2/{}/manifests/{}",
            image.base_url(self.plain_http),
            image.repository,
            image.reference.as_str()
        );
        let resp = self
            .send_with_auth(image, |c| {
                c.put(&url)
                    .header(CONTENT_TYPE, media_type)
                    .body(body.to_vec())
            })
            .await?;
        let resp = ensure_success_with_body(resp).await?;

        let has_oci_subject = resp.headers().contains_key("oci-subject");
        let digest = resp
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .unwrap_or_else(|| sha256_digest(body));

        Ok((digest, has_oci_subject))
    }

    /// `PUT /v2/<repo>/manifests/<ref>` returning the manifest digest.
    pub async fn push_manifest(
        &self,
        image: &ImageRef,
        media_type: &str,
        body: &[u8],
    ) -> Result<String, Error> {
        let (digest, _) = self.push_manifest_raw(image, media_type, body).await?;
        Ok(digest)
    }

    /// Push a referrer manifest with `subject`; falls back to updating the `sha256-<hex>`
    /// referrers tag index when the registry omits `OCI-Subject`.
    pub async fn push_referrer(
        &self,
        image: &ImageRef,
        manifest: &FirmwareManifest,
    ) -> Result<String, Error> {
        let subject = manifest.subject.as_ref().ok_or(Error::MissingSubject)?;
        let body = serde_json::to_vec(manifest)?;
        let computed_digest = sha256_digest(&body);
        let media_type = manifest
            .media_type
            .as_deref()
            .unwrap_or(OCI_IMAGE_MANIFEST_MEDIA_TYPE);

        let target = image.with_reference(Reference::Digest(computed_digest));
        let (digest, has_oci_subject) = self.push_manifest_raw(&target, media_type, &body).await?;

        if !has_oci_subject {
            let fallback_tag = subject.digest.replacen(':', "-", 1);
            let fallback_ref = image.with_reference(Reference::Tag(fallback_tag));
            let mut index = match self.get_manifest(&fallback_ref).await {
                Ok((_, existing)) => serde_json::from_slice::<ImageIndex>(&existing)?,
                Err(Error::HttpStatus { status: 404, .. }) => ImageIndex {
                    schema_version: 2,
                    media_type: Some(OCI_IMAGE_INDEX_MEDIA_TYPE.into()),
                    manifests: Vec::new(),
                    annotations: BTreeMap::new(),
                },
                Err(e) => return Err(e),
            };

            if !index.manifests.iter().any(|d| d.digest == digest) {
                index.manifests.push(Descriptor {
                    media_type: media_type.to_string(),
                    digest: digest.clone(),
                    size: body.len() as u64,
                    platform: None,
                    annotations: manifest.annotations.clone(),
                    artifact_type: manifest.artifact_type.clone(),
                });
                let idx_bytes = serde_json::to_vec(&index)?;
                self.push_manifest(&fallback_ref, OCI_IMAGE_INDEX_MEDIA_TYPE, &idx_bytes)
                    .await?;
            }
        }

        Ok(digest)
    }
}

fn ensure_success(resp: &Response) -> Result<(), Error> {
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(Error::HttpStatus {
            status: resp.status().as_u16(),
            body: String::new(),
        })
    }
}

async fn ensure_success_with_body(resp: Response) -> Result<Response, Error> {
    if resp.status().is_success() {
        Ok(resp)
    } else {
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        Err(Error::HttpStatus { status, body })
    }
}
