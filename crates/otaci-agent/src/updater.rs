use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::state::AgentError;

pub trait Updater {
    fn boot_id(&self) -> Result<String, AgentError>;
    fn active_slot(&self) -> Result<String, AgentError>;
    fn install(&self, bundle_path: &Path) -> Result<String, AgentError>;
    fn mark_good(&self) -> Result<(), AgentError>;
    fn mark_bad(&self) -> Result<(), AgentError>;
}

fn default_boot_id() -> u64 {
    1
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MockSlots {
    active_slot: String,
    pending_slot: Option<String>,
    #[serde(default = "default_boot_id")]
    boot_id: u64,
    #[serde(default = "default_true")]
    simulate_reboot: bool,
    last_action: String,
    installs: u64,
}

impl Default for MockSlots {
    fn default() -> Self {
        Self {
            active_slot: "slot-a".to_string(),
            pending_slot: None,
            boot_id: default_boot_id(),
            simulate_reboot: true,
            last_action: "init".to_string(),
            installs: 0,
        }
    }
}

/// Local A/B slot simulator for testing and demos.
pub struct MockUpdater {
    dir: PathBuf,
}

impl MockUpdater {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn slots_path(&self) -> PathBuf {
        self.dir.join("slots.json")
    }

    fn load_slots(&self) -> Result<MockSlots, AgentError> {
        let path = self.slots_path();
        if !path.exists() {
            return Ok(MockSlots::default());
        }
        Ok(serde_json::from_slice(&fs::read(path)?)?)
    }

    fn save_slots(&self, slots: &MockSlots) -> Result<(), AgentError> {
        fs::create_dir_all(&self.dir)?;
        let path = self.slots_path();
        let tmp = self.dir.join("slots.json.tmp");
        let mut f = File::create(&tmp)?;
        f.write_all(&serde_json::to_vec_pretty(slots)?)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &path)?;
        Ok(())
    }
}

impl Updater for MockUpdater {
    fn boot_id(&self) -> Result<String, AgentError> {
        let slots = self.load_slots()?;
        let effective = if slots.pending_slot.is_some() && slots.simulate_reboot {
            slots.boot_id + 1
        } else {
            slots.boot_id
        };
        Ok(effective.to_string())
    }

    fn active_slot(&self) -> Result<String, AgentError> {
        let slots = self.load_slots()?;
        // Simulates normal boot into pending_slot after install; if bootloader
        // rolled back (pending_slot cleared), returns the active_slot instead.
        Ok(slots.pending_slot.unwrap_or(slots.active_slot))
    }

    fn install(&self, bundle_path: &Path) -> Result<String, AgentError> {
        let mut slots = self.load_slots()?;
        let inactive = if slots.active_slot == "slot-a" {
            "slot-b"
        } else {
            "slot-a"
        };
        let slot_dir = self.dir.join(inactive);
        fs::create_dir_all(&slot_dir)?;
        fs::copy(bundle_path, slot_dir.join("bundle.bin"))?;

        slots.pending_slot = Some(inactive.to_string());
        slots.installs += 1;
        slots.last_action = "install".to_string();
        self.save_slots(&slots)?;
        Ok(inactive.to_string())
    }

    fn mark_good(&self) -> Result<(), AgentError> {
        let mut slots = self.load_slots()?;
        if let Some(pending) = slots.pending_slot.take() {
            slots.active_slot = pending;
        }
        slots.boot_id += 1;
        slots.simulate_reboot = true;
        slots.last_action = "mark_good".to_string();
        self.save_slots(&slots)?;
        Ok(())
    }

    fn mark_bad(&self) -> Result<(), AgentError> {
        let mut slots = self.load_slots()?;
        slots.pending_slot = None;
        slots.boot_id += 1;
        slots.simulate_reboot = true;
        slots.last_action = "mark_bad".to_string();
        self.save_slots(&slots)?;
        Ok(())
    }
}

/// Embedded Linux RAUC A/B updater backend.
pub struct RaucUpdater;

impl RaucUpdater {
    fn run(args: &[&str]) -> Result<(), AgentError> {
        let status = Command::new("rauc").args(args).status()?;
        if !status.success() {
            return Err(format!("rauc {} exited with {status}", args.join(" ")).into());
        }
        Ok(())
    }

    fn query_slots() -> Result<(String, Option<String>), AgentError> {
        let out = Command::new("rauc")
            .args(["status", "--output-format=json"])
            .output()?;
        if !out.status.success() {
            return Err(format!("rauc status exited with {}", out.status).into());
        }
        parse_rauc_slots(&out.stdout)
    }
}

/// Extract `(booted_bootname, inactive_bootname)` from `rauc status --output-format=json`.
fn parse_rauc_slots(json: &[u8]) -> Result<(String, Option<String>), AgentError> {
    let v: serde_json::Value = serde_json::from_slice(json)?;
    let slots = v
        .get("slots")
        .and_then(|s| s.as_array())
        .ok_or("rauc status JSON missing 'slots' array")?;

    let mut booted: Option<String> = None;
    let mut inactive_candidates: Vec<String> = Vec::new();

    for entry in slots {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        for info in obj.values() {
            let Some(state) = info.get("state").and_then(|s| s.as_str()) else {
                continue;
            };
            let Some(bootname) = info
                .get("bootname")
                .and_then(|b| b.as_str())
                .filter(|b| !b.is_empty())
            else {
                continue;
            };
            if state == "booted" && booted.is_none() {
                booted = Some(bootname.to_string());
            } else if state == "inactive" {
                inactive_candidates.push(bootname.to_string());
            }
        }
    }

    let booted = booted.ok_or("rauc status JSON missing booted slot bootname")?;
    let inactive = inactive_candidates.into_iter().find(|b| b != &booted);
    Ok((booted, inactive))
}

impl Updater for RaucUpdater {
    fn boot_id(&self) -> Result<String, AgentError> {
        Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
            .trim()
            .to_string())
    }

    fn active_slot(&self) -> Result<String, AgentError> {
        Ok(Self::query_slots()?.0)
    }

    fn install(&self, bundle_path: &Path) -> Result<String, AgentError> {
        let (_, inactive) = Self::query_slots()?;
        let target_slot =
            inactive.ok_or("rauc status JSON did not report an inactive target slot")?;
        let path_str = bundle_path
            .to_str()
            .ok_or("bundle path is not valid UTF-8")?;
        Self::run(&["install", path_str])?;
        Ok(target_slot)
    }

    fn mark_good(&self) -> Result<(), AgentError> {
        Self::run(&["status", "mark-good"])
    }

    fn mark_bad(&self) -> Result<(), AgentError> {
        Self::run(&["status", "mark-bad"])
    }
}

#[cfg(test)]
mod tests {
    use super::parse_rauc_slots;

    #[test]
    fn parses_booted_and_inactive_rauc_slots() {
        let sample = br#"{
            "booted": "A",
            "slots": [
                {"rootfs.0": {"class": "rootfs", "bootname": "A", "state": "booted"}},
                {"rootfs.1": {"class": "rootfs", "bootname": "B", "state": "inactive"}}
            ]
        }"#;
        let (booted, inactive) = parse_rauc_slots(sample).unwrap();
        assert_eq!(booted, "A");
        assert_eq!(inactive.as_deref(), Some("B"));
    }

    #[test]
    fn resolves_bootname_when_top_level_booted_is_device_path() {
        let sample = br#"{
            "booted": "/dev/mmcblk0p3",
            "slots": [
                {"rootfs.0": {"class": "rootfs", "bootname": "A", "state": "inactive"}},
                {"rootfs.1": {"class": "rootfs", "bootname": "B", "state": "booted"}}
            ]
        }"#;
        let (booted, inactive) = parse_rauc_slots(sample).unwrap();
        assert_eq!(booted, "B");
        assert_eq!(inactive.as_deref(), Some("A"));
    }

    #[test]
    fn fails_when_booted_slot_bootname_cannot_be_resolved() {
        let sample = br#"{
            "booted": "/dev/mmcblk0p3",
            "slots": [
                {"rootfs.0": {"class": "rootfs", "bootname": "A", "state": "inactive"}}
            ]
        }"#;
        assert!(parse_rauc_slots(sample).is_err());
    }
}
