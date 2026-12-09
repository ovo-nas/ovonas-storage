//! Btrfs profile（Data / Metadata 分开管理，§4.3）。
//!
//! 关键约束：
//! - 第一阶段只开放 Single / RAID0 / RAID1 / RAID1C3 / RAID1C4 / RAID10；
//! - **RAID5 / RAID6 在第一阶段拒绝**：Btrfs 上游的 RAID5/6 仍有 write hole 与
//!   校验和修复不完整的问题，某些损坏场景下 scrub 无法判断哪份数据正确。规格要求
//!   等上游稳定性得到充分确认后再开放，因此这里在参数解析阶段就直接报错，
//!   UI 可以展示该 profile，但提交时必然被拒绝；
//! - Data Profile 与 Metadata Profile 是两个独立参数，不能合并成一个 "RAID 级别"。

use crate::error::{Error, Result};

/// Btrfs 数据/元数据副本布局。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BtrfsProfile {
    /// 单副本，无冗余。
    Single,
    /// 条带化，无冗余；任一设备损坏即整池数据不可用。
    Raid0,
    /// 两副本。
    Raid1,
    /// 三副本。
    Raid1C3,
    /// 四副本。
    Raid1C4,
    /// 条带 + 镜像（至少 4 块设备）。
    Raid10,
}

impl BtrfsProfile {
    /// `mkfs.btrfs -d/-m` 接受的小写参数。
    #[must_use]
    pub fn as_arg(self) -> &'static str {
        match self {
            Self::Single => "single",
            Self::Raid0 => "raid0",
            Self::Raid1 => "raid1",
            Self::Raid1C3 => "raid1c3",
            Self::Raid1C4 => "raid1c4",
            Self::Raid10 => "raid10",
        }
    }

    /// 第一阶段开放的 profile。
    #[must_use]
    pub fn supported() -> &'static [Self] {
        &[
            Self::Single,
            Self::Raid0,
            Self::Raid1,
            Self::Raid1C3,
            Self::Raid1C4,
            Self::Raid10,
        ]
    }

    /// 解析 profile 参数。
    ///
    /// 显式区分三种失败：RAID5/6（已知但第一阶段禁用）、未知名称、空值。
    pub fn from_arg(value: &str) -> Result<Self> {
        let normalized = value.trim().to_ascii_lowercase();
        let normalized = normalized.replace(['-', '_'], "");
        match normalized.as_str() {
            "single" => Ok(Self::Single),
            "raid0" => Ok(Self::Raid0),
            "raid1" => Ok(Self::Raid1),
            "raid1c3" => Ok(Self::Raid1C3),
            "raid1c4" => Ok(Self::Raid1C4),
            "raid10" => Ok(Self::Raid10),
            "raid5" | "raid6" => Err(Error::UnsupportedProfile {
                profile: normalized,
                reason: "第一阶段禁用 RAID5/6：上游仍有 write hole 与校验和修复问题（§4.3）",
            }),
            _ => Err(Error::UnknownProfile(value.to_owned())),
        }
    }

    /// 该 profile 至少需要的设备数（也是"移除设备后是否仍合法"的下限）。
    #[must_use]
    pub fn min_devices(self) -> usize {
        match self {
            Self::Single => 1,
            Self::Raid0 => 2,
            Self::Raid1 => 2,
            Self::Raid1C3 => 3,
            Self::Raid1C4 => 4,
            Self::Raid10 => 4,
        }
    }

    /// 名义副本数（RAID0 / Single 为 1）。
    #[must_use]
    pub fn copies(self) -> u8 {
        match self {
            Self::Single | Self::Raid0 => 1,
            Self::Raid1 => 2,
            Self::Raid1C3 => 3,
            Self::Raid1C4 => 4,
            Self::Raid10 => 2,
        }
    }

    /// 单设备损坏是否直接导致数据丢失。
    #[must_use]
    pub fn is_data_loss_risk(self) -> bool {
        matches!(self, Self::Single | Self::Raid0)
    }
}

impl std::fmt::Display for BtrfsProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_arg())
    }
}

impl std::str::FromStr for BtrfsProfile {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        Self::from_arg(value)
    }
}

/// Data 与 Metadata 的独立组合。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct BtrfsProfiles {
    pub data: BtrfsProfile,
    pub metadata: BtrfsProfile,
}

impl BtrfsProfiles {
    #[must_use]
    pub fn new(data: BtrfsProfile, metadata: BtrfsProfile) -> Self {
        Self { data, metadata }
    }

    /// 单设备存储池的默认值。
    #[must_use]
    pub fn single() -> Self {
        Self::new(BtrfsProfile::Single, BtrfsProfile::Single)
    }

    /// 从两个参数字符串构造（`-d` / `-m` 的输入）。
    pub fn from_args(data: &str, metadata: &str) -> Result<Self> {
        Ok(Self::new(
            BtrfsProfile::from_arg(data)?,
            BtrfsProfile::from_arg(metadata)?,
        ))
    }

    /// 校验设备数量是否满足两个 profile 的下限。
    pub fn validate(&self, device_count: usize) -> Result<()> {
        for profile in [self.data, self.metadata] {
            let required = profile.min_devices();
            if device_count < required {
                return Err(Error::InsufficientDevices {
                    profile: profile.as_arg(),
                    required,
                    actual: device_count,
                });
            }
        }
        Ok(())
    }

    /// 组合的最小设备数（取两者较大值）。
    #[must_use]
    pub fn min_devices(&self) -> usize {
        self.data.min_devices().max(self.metadata.min_devices())
    }
}

impl Default for BtrfsProfiles {
    fn default() -> Self {
        Self::single()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_supported_profiles() {
        for profile in BtrfsProfile::supported() {
            assert_eq!(
                BtrfsProfile::from_arg(profile.as_arg()).expect("parse"),
                *profile
            );
        }
    }

    #[test]
    fn rejects_raid5_and_raid6_with_reason() {
        for name in ["raid5", "raid6", "RAID5"] {
            let error = BtrfsProfile::from_arg(name).expect_err("must be rejected");
            match error {
                Error::UnsupportedProfile { reason, .. } => {
                    assert!(reason.contains("RAID5/6"));
                }
                other => panic!("unexpected error: {other}"),
            }
        }
    }

    #[test]
    fn rejects_unknown_profile() {
        assert!(matches!(
            BtrfsProfile::from_arg("raidz2"),
            Err(Error::UnknownProfile(_))
        ));
        assert!(BtrfsProfile::from_arg("").is_err());
    }

    #[test]
    fn accepts_common_spellings() {
        assert_eq!(
            BtrfsProfile::from_arg("RAID-1").expect("parse"),
            BtrfsProfile::Raid1
        );
        assert_eq!(
            BtrfsProfile::from_arg(" raid_1c3 ").expect("parse"),
            BtrfsProfile::Raid1C3
        );
    }

    #[test]
    fn device_count_is_enforced_per_profile() {
        let profiles = BtrfsProfiles::new(BtrfsProfile::Raid1, BtrfsProfile::Raid1C3);
        let error = profiles.validate(2).expect_err("need 3");
        assert!(matches!(
            error,
            Error::InsufficientDevices {
                required: 3,
                actual: 2,
                ..
            }
        ));
        assert!(profiles.validate(3).is_ok());
        assert_eq!(profiles.min_devices(), 3);
    }

    #[test]
    fn data_and_metadata_are_independent() {
        let profiles = BtrfsProfiles::from_args("single", "raid1c4").expect("profiles");
        assert_eq!(profiles.data, BtrfsProfile::Single);
        assert_eq!(profiles.metadata, BtrfsProfile::Raid1C4);
        assert_eq!(profiles.min_devices(), 4);
        // Data 用 single 但 Metadata 用 raid1c4 是合法组合，不应被合并成单一 RAID。
        assert!(profiles.validate(4).is_ok());
    }

    #[test]
    fn single_disk_profiles_have_no_redundancy() {
        assert!(BtrfsProfile::Single.is_data_loss_risk());
        assert!(BtrfsProfile::Raid0.is_data_loss_risk());
        assert!(!BtrfsProfile::Raid1.is_data_loss_risk());
        assert_eq!(BtrfsProfile::Raid1C4.copies(), 4);
    }
}
