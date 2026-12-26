use serde::Deserialize;

use crate::Error;

#[derive(Debug, Clone)]
pub enum Auth {
    Anonymous,
    Basic { username: String, password: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Challenge {
    Bearer {
        realm: String,
        service: Option<String>,
        scope: Option<String>,
    },
    Basic,
}

#[derive(Debug, Deserialize)]
pub struct TokenResponse {
    pub token: Option<String>,
    pub access_token: Option<String>,
}

impl TokenResponse {
    pub fn into_token(self) -> Option<String> {
        self.token.or(self.access_token)
    }
}

/// Parse an OCI `WWW-Authenticate` header (`Bearer realm="...",service="...",scope="..."` or `Basic`).
pub fn parse_www_authenticate(header: &str) -> Result<Challenge, Error> {
    let trimmed = header.trim();
    let Some((scheme, rest)) = trimmed.split_once(char::is_whitespace) else {
        if trimmed.eq_ignore_ascii_case("basic") {
            return Ok(Challenge::Basic);
        }
        return Err(Error::InvalidAuthChallenge(header.to_string()));
    };

    if scheme.eq_ignore_ascii_case("basic") {
        return Ok(Challenge::Basic);
    }
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(Error::InvalidAuthChallenge(header.to_string()));
    }

    let mut realm = None;
    let mut service = None;
    let mut scope = None;

    let mut s = rest.trim();
    while !s.is_empty() {
        let Some((key, after_eq)) = s.split_once('=') else {
            break;
        };
        let key = key.trim().trim_start_matches(',');
        let after_eq = after_eq.trim_start();
        let (val, next) = if let Some(quoted) = after_eq.strip_prefix('"') {
            let Some(end) = quoted.find('"') else {
                return Err(Error::InvalidAuthChallenge(header.to_string()));
            };
            (&quoted[..end], quoted[end + 1..].trim_start())
        } else {
            match after_eq.split_once(',') {
                Some((v, r)) => (v.trim(), r.trim_start()),
                None => (after_eq.trim(), ""),
            }
        };

        match key.to_ascii_lowercase().as_str() {
            "realm" => realm = Some(val.to_string()),
            "service" => service = Some(val.to_string()),
            "scope" => scope = Some(val.to_string()),
            _ => {}
        }

        s = next.strip_prefix(',').unwrap_or(next).trim_start();
    }

    let realm = realm.ok_or_else(|| Error::InvalidAuthChallenge(header.to_string()))?;
    Ok(Challenge::Bearer {
        realm,
        service,
        scope,
    })
}
