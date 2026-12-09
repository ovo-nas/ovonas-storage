//! 分区模型与内核命名解析。
//!
//! `/dev/sdX` 这类内核名会随插拔顺序变化，**不能**作为授权目标（§21.3）。
//! 分区本身可以携带 PARTUUID / UUID，作为 `/dev/disk/by-id` 缺失时的次选稳定标识。

use std::path::PathBuf;

use crate::device::discovery::{StableDeviceId, StableIdKind};

/// 一个分区。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Partition {
    /// 内核名，例如 `nvme0n1p2`。
    pub name: String,
    #[serde(skip)]
    pub dev_path: PathBuf,
    /// 分区号（sysfs `partition` 属性）。
    pub number: u32,
    pub size_bytes: u64,
    /// 起始扇区（sysfs `start`，部分设备缺失）。
    pub start_sector: Option<u64>,
    /// GPT/MBR 分区 UUID（`/dev/disk/by-partuuid`）。
    pub partuuid: Option<String>,
    /// 文件系统 UUID（`/dev/disk/by-uuid`），未格式化时为 `None`。
    pub uuid: Option<String>,
}

impl Partition {
    /// 稳定标识：PARTUUID 优先于文件系统 UUID。
    #[must_use]
    pub fn stable_id(&self) -> Option<StableDeviceId> {
        if let Some(partuuid) = &self.partuuid {
            return Some(StableDeviceId::new(
                StableIdKind::PartUuid,
                partuuid.clone(),
            ));
        }
        self.uuid
            .as_ref()
            .map(|uuid| StableDeviceId::new(StableIdKind::Uuid, uuid.clone()))
    }

    /// 是否已经有文件系统（用于识别"已有布局"，不自动接管，§4.5）。
    #[must_use]
    pub fn is_formatted(&self) -> bool {
        self.uuid.is_some()
    }
}

/// 从内核名推断父磁盘名：
/// `sda1 → sda`、`nvme0n1p2 → nvme0n1`、`mmcblk0p1 → mmcblk0`、`md0p1 → md0`。
///
/// 只做命名解析，不读 sysfs；调用方应优先相信 `sys/class/block/<name>/partition`。
#[must_use]
pub fn partition_parent(name: &str) -> Option<String> {
    // nvme / mmcblk / md / loop 等"字母结尾 + pN"的命名。
    if let Some(index) = name.rfind('p') {
        let (prefix, suffix) = name.split_at(index);
        let suffix = &suffix[1..];
        let parent_like = prefix.starts_with("nvme")
            || prefix.starts_with("mmcblk")
            || prefix.starts_with("md")
            || prefix.starts_with("loop")
            || prefix.starts_with("nbd");
        if parent_like
            && !suffix.is_empty()
            && suffix.bytes().all(|byte| byte.is_ascii_digit())
            && prefix.ends_with(|ch: char| ch.is_ascii_digit())
        {
            return Some(prefix.to_owned());
        }
    }

    // sd / vd / hd / xvd：去掉尾部数字。
    if ["sd", "vd", "hd", "xvd"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
    {
        let trimmed = name.trim_end_matches(|ch: char| ch.is_ascii_digit());
        if trimmed.len() < name.len() && trimmed.ends_with(|ch: char| ch.is_ascii_alphabetic()) {
            return Some(trimmed.to_owned());
        }
    }

    None
}

/// 是否是分区命名（含 "pN" 或 "sdX1" 形式）；仅作提示，权威来源是 sysfs。
#[must_use]
pub fn looks_like_partition(name: &str) -> bool {
    partition_parent(name).is_some()
}

/// 解析 sysfs 的扇区计数（512 字节/扇区）。非法内容返回 `None`。
#[must_use]
pub fn parse_sectors(text: &str) -> Option<u64> {
    text.trim().parse::<u64>().ok()
}

/// 扇区数换算成字节，饱和处理避免异常值回绕。
#[must_use]
pub fn sectors_to_bytes(sectors: u64) -> u64 {
    sectors.saturating_mul(512)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nvme_partitions_keep_controller_namespace() {
        assert_eq!(partition_parent("nvme0n1p2").as_deref(), Some("nvme0n1"));
        assert_eq!(partition_parent("nvme1n2p12").as_deref(), Some("nvme1n2"));
        assert_eq!(partition_parent("nvme0n1"), None);
    }

    #[test]
    fn sd_vd_mmc_partitions_are_recognised() {
        assert_eq!(partition_parent("sda1").as_deref(), Some("sda"));
        assert_eq!(partition_parent("sdaa12").as_deref(), Some("sdaa"));
        assert_eq!(partition_parent("vdb3").as_deref(), Some("vdb"));
        assert_eq!(partition_parent("mmcblk0p1").as_deref(), Some("mmcblk0"));
        assert_eq!(partition_parent("md0p1").as_deref(), Some("md0"));
    }

    #[test]
    fn whole_disks_are_not_partitions() {
        for name in ["sda", "vdb", "nvme0n1", "mmcblk0", "dm-0", "md0", "loop0"] {
            assert_eq!(partition_parent(name), None, "{name}");
            assert!(!looks_like_partition(name), "{name}");
        }
    }

    #[test]
    fn sectors_convert_to_bytes() {
        assert_eq!(parse_sectors(" 2048\n"), Some(2048));
        assert_eq!(parse_sectors("oops"), None);
        assert_eq!(sectors_to_bytes(2_000_000_000), 1_024_000_000_000);
    }

    #[test]
    fn stable_id_prefers_partuuid() {
        let partition = Partition {
            name: "sda1".to_owned(),
            dev_path: PathBuf::from("/dev/sda1"),
            number: 1,
            size_bytes: 1024,
            start_sector: Some(2048),
            partuuid: Some("0123abcd-01".to_owned()),
            uuid: Some("11111111-2222-3333-4444-555555555555".to_owned()),
        };
        let id = partition.stable_id().expect("stable id");
        assert_eq!(id.kind(), StableIdKind::PartUuid);
        assert_eq!(id.as_path(), "/dev/disk/by-partuuid/0123abcd-01");
        assert!(partition.is_formatted());
    }
}
