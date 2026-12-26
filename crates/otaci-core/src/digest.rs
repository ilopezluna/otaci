use alloc::string::String;
use sha2::{Digest, Sha256};

use crate::Error;

const SHA256_PREFIX: &str = "sha256:";
const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";

/// Compute the OCI `sha256:<64-lowercase-hex>` digest of `data`.
pub fn sha256_digest(data: &[u8]) -> String {
    let mut verifier = Sha256Verifier::new();
    verifier.update(data);
    verifier.finalize_digest()
}

/// Verify that `data` matches `expected` (`sha256:<64-lowercase-hex>`).
pub fn verify_sha256_digest(data: &[u8], expected: &str) -> Result<(), Error> {
    let mut verifier = Sha256Verifier::new();
    verifier.update(data);
    verifier.verify(expected)
}

/// Return true if `digest` has the form `sha256:<64 lowercase hex chars>`.
pub fn is_valid_sha256_digest(digest: &str) -> bool {
    let Some(hex) = digest.strip_prefix(SHA256_PREFIX) else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Streaming SHA-256 verifier for firmware payloads.
#[derive(Debug, Default, Clone)]
pub struct Sha256Verifier {
    hasher: Sha256,
}

impl Sha256Verifier {
    pub fn new() -> Self {
        Self {
            hasher: Sha256::new(),
        }
    }

    pub fn update(&mut self, chunk: &[u8]) {
        self.hasher.update(chunk);
    }

    pub fn finalize_digest(self) -> String {
        let bytes = self.hasher.finalize();
        let mut out = String::with_capacity(SHA256_PREFIX.len() + 64);
        out.push_str(SHA256_PREFIX);
        for b in bytes {
            out.push(HEX_CHARS[(b >> 4) as usize] as char);
            out.push(HEX_CHARS[(b & 0x0f) as usize] as char);
        }
        out
    }

    pub fn verify(self, expected: &str) -> Result<(), Error> {
        if !is_valid_sha256_digest(expected) {
            return Err(Error::InvalidDigest(String::from(expected)));
        }
        let actual = self.finalize_digest();
        if actual == expected {
            Ok(())
        } else {
            Err(Error::DigestMismatch {
                expected: String::from(expected),
                actual,
            })
        }
    }
}
