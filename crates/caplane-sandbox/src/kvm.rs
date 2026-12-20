use crate::{
    validate_egress_host, IsolationLevel, Result, SandboxBackend, SandboxError, SandboxOutput,
    SandboxRequest,
};
use caplane_core::scan_hidden_unicode;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Component, Path};

pub const METADATA_IPV4: &str = "169.254.169.254";

fn validate_artifact_path(path: &str, label: &str) -> Result<()> {
    if path.is_empty()
        || path.contains('\0')
        || path.chars().any(char::is_control)
        || scan_hidden_unicode(path).is_some()
    {
        return Err(SandboxError::InvalidConfig(format!(
            "invalid or unsafe {label} path"
        )));
    }
    let p = Path::new(path);
    let is_abs = p.is_absolute() || path.starts_with('/');
    if !is_abs || p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(SandboxError::InvalidConfig(format!(
            "{label} path must be absolute without parent traversal"
        )));
    }
    Ok(())
}

fn is_regular_non_symlink(path: &str) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file())
}

/// Firecracker / libkrun microVM security configuration.
/// Default-deny egress, blocked cloud metadata IP, read-only rootfs, ephemeral scratch disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirecrackerConfig {
    pub vcpu_count: u8,
    pub mem_size_mib: u32,
    pub kernel_image_path: String,
    pub rootfs_path: String,
    pub rootfs_read_only: bool,
    pub scratch_disk_bytes: u64,
    pub egress_default_deny: bool,
    pub egress_allowlist: Vec<String>,
    pub block_metadata_ip: bool,
    pub snapshot_path: Option<String>,
    pub vmm_binary_path: String,
}

impl Default for FirecrackerConfig {
    fn default() -> Self {
        Self {
            vcpu_count: 1,
            mem_size_mib: 256,
            kernel_image_path: "/var/lib/khaquon/vmlinux".into(),
            rootfs_path: "/var/lib/khaquon/rootfs.ext4".into(),
            rootfs_read_only: true,
            scratch_disk_bytes: 64 * 1024 * 1024,
            egress_default_deny: true,
            egress_allowlist: Vec::new(),
            block_metadata_ip: true,
            snapshot_path: None,
            vmm_binary_path: "/usr/bin/firecracker".into(),
        }
    }
}

impl FirecrackerConfig {
    pub fn validate(&self) -> Result<()> {
        if self.vcpu_count == 0 || self.vcpu_count > 16 {
            return Err(SandboxError::InvalidConfig(
                "vcpu_count must be 1..=16".into(),
            ));
        }
        if self.mem_size_mib < 64 || self.mem_size_mib > 16_384 {
            return Err(SandboxError::InvalidConfig(
                "mem_size_mib must be 64..=16384".into(),
            ));
        }
        if !self.rootfs_read_only {
            return Err(SandboxError::InvalidConfig(
                "rootfs_read_only must be true (fail closed)".into(),
            ));
        }
        if !self.egress_default_deny {
            return Err(SandboxError::InvalidConfig(
                "egress_default_deny must be true (fail closed)".into(),
            ));
        }
        if !self.block_metadata_ip {
            return Err(SandboxError::InvalidConfig(
                "block_metadata_ip (169.254.169.254) must be true".into(),
            ));
        }
        if self.scratch_disk_bytes > 2 * 1024 * 1024 * 1024 {
            return Err(SandboxError::InvalidConfig(
                "scratch_disk_bytes exceeds 2 GiB cap".into(),
            ));
        }
        validate_artifact_path(&self.kernel_image_path, "kernel_image")?;
        validate_artifact_path(&self.rootfs_path, "rootfs")?;
        validate_artifact_path(&self.vmm_binary_path, "vmm_binary")?;
        for host in &self.egress_allowlist {
            validate_egress_host(host)?;
        }
        if let Some(snap) = &self.snapshot_path {
            validate_artifact_path(snap, "snapshot")?;
        }
        Ok(())
    }

    /// True only if all three host artifacts exist as regular non-symlink files.
    pub fn artifacts_present(&self) -> bool {
        is_regular_non_symlink(&self.vmm_binary_path)
            && is_regular_non_symlink(&self.kernel_image_path)
            && is_regular_non_symlink(&self.rootfs_path)
    }
}

/// Probe `/dev/kvm` rw access honestly without elevating privileges.
pub fn probe_kvm_rw() -> bool {
    #[cfg(unix)]
    {
        use std::fs::OpenOptions;
        OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .is_ok()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

pub struct FirecrackerBackend {
    config: FirecrackerConfig,
}

impl FirecrackerBackend {
    pub fn new(config: FirecrackerConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self { config })
    }

    pub fn config(&self) -> &FirecrackerConfig {
        &self.config
    }

    /// Honest host prerequisite probe (KVM rw + non-symlink artifacts present).
    pub fn host_prerequisites_ready(&self) -> bool {
        self.config.validate().is_ok() && probe_kvm_rw() && self.config.artifacts_present()
    }

    /// Snapshot-restore interface (requires live VMM + kernel/rootfs artifacts).
    pub fn validate_snapshot_restore(&self, snapshot_file: &str) -> Result<()> {
        self.config.validate()?;
        validate_artifact_path(snapshot_file, "snapshot_file")?;
        if !self.host_prerequisites_ready() {
            return Err(SandboxError::Unavailable(
                "KVM device or Firecracker kernel/rootfs artifact missing (UNVERIFIED live boot)"
                    .into(),
            ));
        }
        Ok(())
    }
}

impl SandboxBackend for FirecrackerBackend {
    fn name(&self) -> &'static str {
        "firecracker-microvm"
    }

    /// Fail closed until the live VMM launcher/vsock guest agent is provisioned.
    fn isolation_level(&self) -> IsolationLevel {
        IsolationLevel::NoneUnavailable
    }

    fn is_available(&self) -> bool {
        false
    }

    fn execute(&self, req: &SandboxRequest) -> Result<SandboxOutput> {
        self.config.validate()?;
        req.validate()?;
        Err(SandboxError::Unavailable(
            "Firecracker live guest launcher unavailable (fail closed; live guest boot UNVERIFIED)"
                .into(),
        ))
    }
}
