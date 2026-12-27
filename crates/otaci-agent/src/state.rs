use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};

pub type AgentError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingUpdate {
    pub digest: String,
    pub security_version: u64,
    #[serde(default)]
    pub target_slot: String,
    #[serde(default)]
    pub install_boot_id: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentState {
    pub current_digest: Option<String>,
    pub current_security_version: u64,
    pub pending_update: Option<PendingUpdate>,
    #[serde(default)]
    pub failed_digest: Option<String>,
}

impl AgentState {
    pub fn load(path: &Path) -> Result<Self, AgentError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        Ok(serde_json::from_slice(&fs::read(path)?)?)
    }

    /// Write state atomically via sibling temp file + fsync + rename.
    pub fn save_atomic(&self, path: &Path) -> Result<(), AgentError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(self)?;
        let mut f = File::create(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        Ok(())
    }
}
