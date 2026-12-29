use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;

use otaci_core::{StreamVerification, verify_sha256_digest};
use serde::{Deserialize, Serialize};

use crate::state::AgentError;

pub struct StreamSource<'a> {
    pub url: &'a str,
    pub verification: &'a StreamVerification,
}

pub trait Updater: Send + Sync {
    fn boot_id(&self) -> Result<String, AgentError>;
    fn active_slot(&self) -> Result<String, AgentError>;
    fn install(&self, bundle_path: &Path) -> Result<String, AgentError>;
    /// Whether this updater supports streaming/delta installation for `verification_type`.
    fn supports_stream(&self, _verification_type: &str) -> bool {
        false
    }
    /// Install a firmware payload streamed via the loopback HTTP Range proxy.
    ///
    /// Implementations MUST verify the streamed payload against `source.verification.digest`
    /// before committing the target slot.
    fn install_stream(&self, _source: &StreamSource<'_>) -> Option<Result<String, AgentError>> {
        None
    }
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
    #[serde(default)]
    stream_mode: bool,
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
            stream_mode: false,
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

    fn supports_stream(&self, verification_type: &str) -> bool {
        self.load_slots()
            .is_ok_and(|s| s.stream_mode && verification_type == "rugix-bundle-hash")
    }

    fn install_stream(&self, source: &StreamSource<'_>) -> Option<Result<String, AgentError>> {
        let mut slots = match self.load_slots() {
            Ok(s) => s,
            Err(e) => return Some(Err(e)),
        };
        if !slots.stream_mode {
            return None;
        }
        Some((|| {
            if source.verification.kind.is_empty() || source.verification.digest.is_empty() {
                return Err("empty streamVerification metadata".into());
            }
            let body = fetch_http_range(source.url, "bytes=0-15")?;
            verify_sha256_digest(&body, &source.verification.digest)?;
            let inactive = if slots.active_slot == "slot-a" {
                "slot-b"
            } else {
                "slot-a"
            };
            let slot_dir = self.dir.join(inactive);
            fs::create_dir_all(&slot_dir)?;
            fs::write(slot_dir.join("bundle.bin"), &body)?;

            slots.pending_slot = Some(inactive.to_string());
            slots.installs += 1;
            slots.last_action = "install_stream".to_string();
            self.save_slots(&slots)?;
            Ok(inactive.to_string())
        })())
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

fn fetch_http_range(url: &str, range: &str) -> Result<Vec<u8>, AgentError> {
    let rest = url
        .strip_prefix("http://")
        .ok_or("stream source URL must use http://")?;
    let (host_port, path) = match rest.split_once('/') {
        Some((h, p)) => (h, format!("/{p}")),
        None => (rest, "/".to_string()),
    };

    // Exercise HEAD first, then fetch only the requested byte range.
    let mut head_conn = TcpStream::connect(host_port)?;
    write!(
        head_conn,
        "HEAD {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n"
    )?;
    let mut head_raw = Vec::new();
    head_conn.read_to_end(&mut head_raw)?;
    if !head_raw.starts_with(b"HTTP/1.1 200") {
        return Err(format!(
            "unexpected HEAD response from local proxy: {}",
            String::from_utf8_lossy(&head_raw)
        )
        .into());
    }

    let mut conn = TcpStream::connect(host_port)?;
    write!(
        conn,
        "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nRange: {range}\r\nConnection: close\r\n\r\n"
    )?;
    let mut raw = Vec::new();
    conn.read_to_end(&mut raw)?;
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("malformed HTTP response from local proxy")?;
    let head = String::from_utf8_lossy(&raw[..header_end]);
    if !head.starts_with("HTTP/1.1 206") {
        return Err(format!("expected 206 Partial Content from local proxy, got: {head}").into());
    }
    Ok(raw[header_end + 4..].to_vec())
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

/// Embedded Linux Rugix A/B updater backend (`rugix-ctrl`) with streaming/delta support.
pub struct RugixUpdater {
    bin: PathBuf,
    boot_id_path: PathBuf,
}

impl RugixUpdater {
    pub fn new() -> Self {
        let bin = std::env::var_os("OTACI_RUGIX_CTRL")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("rugix-ctrl"));
        let boot_id_path = std::env::var_os("OTACI_BOOT_ID_FILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/proc/sys/kernel/random/boot_id"));
        Self { bin, boot_id_path }
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub fn with_bin(bin: impl Into<PathBuf>) -> Self {
        Self {
            bin: bin.into(),
            ..Self::new()
        }
    }

    fn run(&self, args: &[&str]) -> Result<(), AgentError> {
        let status = Command::new(&self.bin).args(args).status()?;
        if !status.success() {
            return Err(format!(
                "{} {} exited with {status}",
                self.bin.display(),
                args.join(" ")
            )
            .into());
        }
        Ok(())
    }

    fn query_groups(&self) -> Result<(String, String), AgentError> {
        let out = Command::new(&self.bin).args(["system", "info"]).output()?;
        if !out.status.success() {
            return Err(format!(
                "{} system info exited with {}",
                self.bin.display(),
                out.status
            )
            .into());
        }
        parse_rugix_groups(&out.stdout)
    }
}

/// Extract `(active_group, inactive_group)` from `rugix-ctrl system info` JSON.
///
/// Requires an unambiguous A/B layout with exactly one inactive boot group.
fn parse_rugix_groups(json: &[u8]) -> Result<(String, String), AgentError> {
    let v: serde_json::Value = serde_json::from_slice(json)?;
    let boot = v
        .get("boot")
        .ok_or("rugix-ctrl system info JSON missing 'boot' object")?;
    let active = boot
        .get("activeGroup")
        .and_then(|s| s.as_str())
        .filter(|s| !s.is_empty())
        .ok_or("rugix-ctrl system info JSON missing 'boot.activeGroup'")?;
    let groups = boot
        .get("groups")
        .and_then(|g| g.as_object())
        .ok_or("rugix-ctrl system info JSON missing 'boot.groups' object")?;
    let mut inactive_candidates = groups.keys().filter(|k| k.as_str() != active);
    let inactive = inactive_candidates
        .next()
        .ok_or("rugix-ctrl system info JSON has no inactive boot group")?;
    if inactive_candidates.next().is_some() {
        return Err(
            "rugix-ctrl system info JSON has more than one inactive boot group; cannot infer target group"
                .into(),
        );
    }
    Ok((active.to_string(), inactive.clone()))
}

impl Updater for RugixUpdater {
    fn boot_id(&self) -> Result<String, AgentError> {
        Ok(fs::read_to_string(&self.boot_id_path)?.trim().to_string())
    }

    fn active_slot(&self) -> Result<String, AgentError> {
        Ok(self.query_groups()?.0)
    }

    fn supports_stream(&self, verification_type: &str) -> bool {
        verification_type == "rugix-bundle-hash"
    }

    fn install_stream(&self, source: &StreamSource<'_>) -> Option<Result<String, AgentError>> {
        if !self.supports_stream(&source.verification.kind) {
            return None;
        }
        Some((|| {
            let (_, target_group) = self.query_groups()?;
            // `--reboot set` schedules the trial boot without rebooting immediately, so
            // otaci-agent can shut down the loopback proxy and persist pending_update first.
            self.run(&[
                "update",
                "install",
                "--reboot",
                "set",
                "--boot-group",
                &target_group,
                "--bundle-hash",
                &source.verification.digest,
                source.url,
            ])?;
            Ok(target_group)
        })())
    }

    fn install(&self, bundle_path: &Path) -> Result<String, AgentError> {
        let (_, target_group) = self.query_groups()?;
        let path_str = bundle_path
            .to_str()
            .ok_or("bundle path is not valid UTF-8")?;
        self.run(&[
            "update",
            "install",
            "--reboot",
            "set",
            "--boot-group",
            &target_group,
            path_str,
        ])?;
        Ok(target_group)
    }

    fn mark_good(&self) -> Result<(), AgentError> {
        self.run(&["system", "commit"])
    }

    fn mark_bad(&self) -> Result<(), AgentError> {
        // Reboot back into the committed default group so the unhealthy version stops
        // running and Rugix exits the uncommitted trial state (which blocks new installs).
        self.run(&["system", "reboot"])
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_rauc_slots, parse_rugix_groups};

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

    #[test]
    fn parses_rugix_active_a_and_inactive_b() {
        let sample = br#"{
            "boot": {
                "activeGroup": "a",
                "defaultGroup": "a",
                "groups": {"a": {}, "b": {}}
            }
        }"#;
        assert_eq!(
            parse_rugix_groups(sample).unwrap(),
            ("a".to_string(), "b".to_string())
        );
    }

    #[test]
    fn parses_rugix_active_b_and_inactive_a() {
        let sample = br#"{
            "boot": {
                "activeGroup": "b",
                "defaultGroup": "a",
                "groups": {"a": {}, "b": {}}
            }
        }"#;
        assert_eq!(
            parse_rugix_groups(sample).unwrap(),
            ("b".to_string(), "a".to_string())
        );
    }

    #[test]
    fn fails_when_rugix_active_group_is_missing() {
        let sample = br#"{
            "boot": {
                "groups": {"a": {}, "b": {}}
            }
        }"#;
        assert!(parse_rugix_groups(sample).is_err());
    }

    #[test]
    fn fails_when_rugix_has_single_group() {
        let sample = br#"{
            "boot": {
                "activeGroup": "a",
                "groups": {"a": {}}
            }
        }"#;
        assert!(parse_rugix_groups(sample).is_err());
    }

    #[test]
    fn fails_when_rugix_has_more_than_two_groups() {
        let sample = br#"{
            "boot": {
                "activeGroup": "a",
                "groups": {"a": {}, "b": {}, "recovery": {}}
            }
        }"#;
        assert!(parse_rugix_groups(sample).is_err());
    }
}
