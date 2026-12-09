//! 文件系统层：公共类型、ext4、Btrfs。
//!
//! 约束（§4.1 / §4.5）：
//! - 第一阶段只支持 ext4 与 Btrfs，不支持 XFS / ZFS；
//! - 不提供 ext4 ↔ Btrfs 转换，不做自动数据迁移；
//! - 所有函数只返回 [`CommandSpec`]，执行只能发生在 Root Helper。

pub mod btrfs;
pub mod common;
pub mod ext4;
pub mod wipe;

pub use btrfs::{
    BtrfsProfile, BtrfsProfiles, BtrfsUsage, CapacityEstimate, estimate_capacity, parse_btrfs_usage,
};
pub use common::{
    CheckMode, CommandSpec, FilesystemKind, FilesystemUsage, df_usage, is_stable_device_spec,
    is_unstable_device_path, probe, uuid_query, validate_authorization_target,
    validate_device_argument, validate_mount_argument, validate_mount_source,
};
pub use wipe::{WipeLevel, wipe_steps};

use crate::error::{Error, Result};

/// "创建存储池"需要的一次性计划：文件系统 + 设备 + 标签 + profile。
///
/// 它同时是审计里的"操作摘要"来源：同一份计划 → 同一组命令。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MkfsPlan {
    pub filesystem: FilesystemKind,
    pub devices: Vec<String>,
    pub label: Option<String>,
    /// 仅 Btrfs 使用；ext4 必须为 `None`（单设备）。
    pub profiles: Option<BtrfsProfiles>,
}

impl MkfsPlan {
    #[must_use]
    pub fn ext4(device: impl Into<String>, label: Option<String>) -> Self {
        Self {
            filesystem: FilesystemKind::Ext4,
            devices: vec![device.into()],
            label,
            profiles: None,
        }
    }

    #[must_use]
    pub fn btrfs(devices: Vec<String>, label: Option<String>, profiles: BtrfsProfiles) -> Self {
        Self {
            filesystem: FilesystemKind::Btrfs,
            devices,
            label,
            profiles: Some(profiles),
        }
    }

    /// 构造 mkfs 命令，并做跨文件系统的约束校验。
    pub fn command(&self) -> Result<CommandSpec> {
        match self.filesystem {
            FilesystemKind::Ext4 => {
                if self.devices.len() != 1 {
                    return Err(Error::InvalidArgument(format!(
                        "ext4 只支持单设备存储池，收到 {} 块设备",
                        self.devices.len()
                    )));
                }
                if self.profiles.is_some() {
                    return Err(Error::InvalidArgument(
                        "ext4 不支持 Btrfs profile".to_owned(),
                    ));
                }
                ext4::mkfs(&self.devices[0], self.label.as_deref())
            }
            FilesystemKind::Btrfs => {
                let profiles = self.profiles.ok_or_else(|| {
                    Error::InvalidArgument("Btrfs 必须显式给出 Data/Metadata profile".to_owned())
                })?;
                btrfs::mkfs(&self.devices, self.label.as_deref(), profiles)
            }
        }
    }
}

/// 容量查询命令：已挂载时两种文件系统都可以用 `df`，但 Btrfs 用原生 `usage` 更准确。
pub fn usage_command(filesystem: FilesystemKind, target: &str) -> Result<CommandSpec> {
    match filesystem {
        FilesystemKind::Ext4 => ext4::usage(target),
        FilesystemKind::Btrfs => btrfs::usage(target),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ext4_plan_rejects_multiple_devices() {
        let mut plan = MkfsPlan::ext4("/dev/sda1", None);
        plan.devices.push("/dev/sdb1".to_owned());
        assert!(plan.command().is_err());
    }

    #[test]
    fn ext4_plan_rejects_profiles() {
        let mut plan = MkfsPlan::ext4("/dev/sda1", None);
        plan.profiles = Some(BtrfsProfiles::single());
        assert!(plan.command().is_err());
    }

    #[test]
    fn btrfs_plan_requires_profiles() {
        let plan = MkfsPlan {
            filesystem: FilesystemKind::Btrfs,
            devices: vec!["/dev/sda1".to_owned()],
            label: None,
            profiles: None,
        };
        assert!(plan.command().is_err());
    }

    #[test]
    fn plan_commands_are_stable_for_audit() {
        let plan = MkfsPlan::ext4("/dev/disk/by-id/ata-demo", Some("data".to_owned()));
        assert_eq!(
            plan.command().expect("command").to_display(),
            "mkfs.ext4 -F -q -L data /dev/disk/by-id/ata-demo"
        );

        let plan = MkfsPlan::btrfs(
            vec![
                "/dev/disk/by-id/ata-a".to_owned(),
                "/dev/disk/by-id/ata-b".to_owned(),
            ],
            Some("pool".to_owned()),
            BtrfsProfiles::new(BtrfsProfile::Raid1, BtrfsProfile::Raid1),
        );
        assert_eq!(
            plan.command().expect("command").to_display(),
            "mkfs.btrfs -f -L pool -d raid1 -m raid1 /dev/disk/by-id/ata-a /dev/disk/by-id/ata-b"
        );
    }
}
