use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use otaci_core::{Keyring, SigningKey};

pub type CliError = Box<dyn std::error::Error + Send + Sync>;

pub fn generate_keypair(key_id: &str, out_dir: &Path) -> Result<(), CliError> {
    if key_id.trim().is_empty() || key_id.contains('/') || key_id.contains('\\') {
        return Err(format!("invalid key-id: {key_id}").into());
    }
    fs::create_dir_all(out_dir)?;

    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| format!("CSPRNG error: {e}"))?;
    let signing_key = SigningKey::from_bytes(&seed);
    let verifying_key = signing_key.verifying_key();

    let key_path = out_dir.join(format!("{key_id}.key"));
    let pub_path = out_dir.join(format!("{key_id}.pub"));
    let keyring_path = out_dir.join("keyring.json");

    write_private_file(&key_path, BASE64.encode(signing_key.to_bytes()).as_bytes())?;
    let pub_b64 = BASE64.encode(verifying_key.to_bytes());
    fs::write(&pub_path, &pub_b64)?;

    let mut map: BTreeMap<String, String> = if keyring_path.exists() {
        serde_json::from_slice(&fs::read(&keyring_path)?)?
    } else {
        BTreeMap::new()
    };
    map.insert(key_id.to_string(), pub_b64);
    fs::write(&keyring_path, serde_json::to_vec_pretty(&map)?)?;

    println!("generated keypair '{key_id}' in {}", out_dir.display());
    println!("  private key: {}", key_path.display());
    println!("  public key:  {}", pub_path.display());
    println!("  keyring:     {}", keyring_path.display());
    Ok(())
}

fn write_private_file(path: &Path, data: &[u8]) -> Result<(), CliError> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(data)?;
    }
    #[cfg(not(unix))]
    {
        fs::write(path, data)?;
    }
    Ok(())
}

pub fn load_signing_key(path: &Path) -> Result<SigningKey, CliError> {
    let raw = fs::read_to_string(path)?;
    let bytes = BASE64
        .decode(raw.trim())
        .map_err(|e| format!("invalid base64 private key {}: {e}", path.display()))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("private key {} must be 32 bytes", path.display()))?;
    Ok(SigningKey::from_bytes(&arr))
}

pub fn load_keyring(path: &Path) -> Result<Keyring, CliError> {
    let map: BTreeMap<String, String> = serde_json::from_slice(&fs::read(path)?)?;
    let mut keyring = Keyring::new();
    for (key_id, pub_b64) in map {
        let bytes = BASE64
            .decode(pub_b64.trim())
            .map_err(|e| format!("invalid base64 public key for '{key_id}': {e}"))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| format!("public key for '{key_id}' must be 32 bytes"))?;
        keyring.insert_bytes(key_id, &arr)?;
    }
    Ok(keyring)
}
