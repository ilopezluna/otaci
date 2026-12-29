mod auth;
mod client;
mod reference;

use std::fmt;

pub use auth::Auth;
pub use client::{BlobResponse, OciClient};
pub use reference::{ImageRef, Reference, Scheme};

#[derive(Debug)]
pub enum Error {
    InvalidReference(String),
    Http(reqwest::Error),
    HttpStatus { status: u16, body: String },
    MissingHeader(&'static str),
    InvalidAuthChallenge(String),
    MissingSubject,
    Io(std::io::Error),
    Json(serde_json::Error),
    Core(otaci_core::Error),
}

impl From<reqwest::Error> for Error {
    fn from(e: reqwest::Error) -> Self {
        Self::Http(e)
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Self::Json(e)
    }
}

impl From<otaci_core::Error> for Error {
    fn from(e: otaci_core::Error) -> Self {
        Self::Core(e)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidReference(r) => write!(f, "invalid OCI image reference: {r}"),
            Self::Http(e) => write!(f, "HTTP error: {e}"),
            Self::HttpStatus { status, body } => write!(f, "registry HTTP {status}: {body}"),
            Self::MissingHeader(h) => write!(f, "missing expected HTTP header: {h}"),
            Self::InvalidAuthChallenge(c) => write!(f, "invalid WWW-Authenticate challenge: {c}"),
            Self::MissingSubject => write!(f, "referrer manifest must specify a subject"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Json(e) => write!(f, "JSON error: {e}"),
            Self::Core(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}
