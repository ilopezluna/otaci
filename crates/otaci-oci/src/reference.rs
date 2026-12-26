use otaci_core::is_valid_sha256_digest;

use crate::Error;

const DOCKER_HUB_REGISTRY: &str = "registry-1.docker.io";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Https,
    Http,
}

impl Scheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Http => "http",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reference {
    Tag(String),
    Digest(String),
}

impl Reference {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Tag(t) | Self::Digest(t) => t,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRef {
    pub scheme: Scheme,
    pub registry: String,
    pub repository: String,
    pub reference: Reference,
}

impl ImageRef {
    /// Parse `[http(s)://][registry/]<repository>[:tag|@digest]`.
    pub fn parse(input: &str) -> Result<Self, Error> {
        let err = || Error::InvalidReference(input.to_string());
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(err());
        }

        let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
            (Scheme::Http, r)
        } else if let Some(r) = trimmed.strip_prefix("https://") {
            (Scheme::Https, r)
        } else {
            (Scheme::Https, trimmed)
        };

        // Split off @digest or :tag (only after the last '/' so registry:port is preserved).
        let (name_part, reference) = if let Some((name, digest)) = rest.split_once('@') {
            if !is_valid_sha256_digest(digest) {
                return Err(err());
            }
            (name, Reference::Digest(digest.to_string()))
        } else {
            let last_slash = rest.rfind('/');
            let tag_colon = rest.rfind(':').filter(|&pos| last_slash.is_none_or(|s| pos > s));
            match tag_colon {
                Some(pos) => {
                    let tag = &rest[pos + 1..];
                    if tag.is_empty() {
                        return Err(err());
                    }
                    (&rest[..pos], Reference::Tag(tag.to_string()))
                }
                None => (rest, Reference::Tag("latest".to_string())),
            }
        };

        if name_part.is_empty() {
            return Err(err());
        }

        let (raw_registry, raw_repo) = match name_part.split_once('/') {
            Some((first, remainder))
                if first.contains('.') || first.contains(':') || first == "localhost" =>
            {
                (first, remainder)
            }
            _ => (DOCKER_HUB_REGISTRY, name_part),
        };

        if raw_registry.is_empty() || raw_repo.is_empty() {
            return Err(err());
        }

        let registry = match raw_registry {
            "docker.io" | "index.docker.io" => DOCKER_HUB_REGISTRY.to_string(),
            other => other.to_string(),
        };

        let repository = if registry == DOCKER_HUB_REGISTRY && !raw_repo.contains('/') {
            format!("library/{raw_repo}")
        } else {
            raw_repo.to_string()
        };

        Ok(Self {
            scheme,
            registry,
            repository,
            reference,
        })
    }

    pub fn base_url(&self, force_http: bool) -> String {
        let scheme = if force_http {
            Scheme::Http
        } else {
            self.scheme
        };
        format!("{}://{}", scheme.as_str(), self.registry)
    }

    pub fn with_reference(&self, reference: Reference) -> Self {
        Self {
            scheme: self.scheme,
            registry: self.registry.clone(),
            repository: self.repository.clone(),
            reference,
        }
    }
}
