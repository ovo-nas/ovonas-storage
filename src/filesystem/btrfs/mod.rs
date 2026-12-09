//! Btrfs：mkfs / check / usage / scrub / balance / subvolume / snapshot / device。
//!
//! 只构造命令，不执行。`device add` / `device remove` 都属于高危操作（§2.4 / §21.3），
//! 调用方必须展示剩余冗余并走二次认证；本模块提供
//! [`assess_removal`] 用于生成"移除后会剩多少副本"的预览。

pub mod profile;

pub use profile::{BtrfsProfile, BtrfsProfiles};

use crate::error::{Error, Result};
use crate::filesystem::common::{
    CheckMode, CommandSpec, join_under, validate_device_argument, validate_mount_argument,
};

/// 创建 Btrfs 文件系统（支持多设备）。
///
/// 参数顺序固定为 `mkfs.btrfs -f [ -L label ] -d <data> -m <metadata> <dev>...`，
/// 这样审计日志可以稳定比较。
pub fn mkfs(
    devices: &[String],
    label: Option<&str>,
    profiles: BtrfsProfiles,
) -> Result<CommandSpec> {
    if devices.is_empty() {
        return Err(Error::InvalidArgument("至少需要 1 块设备".to_owned()));
    }
    let mut validated = Vec::with_capacity(devices.len());
    for device in devices {
        validated.push(validate_device_argument(device)?.to_owned());
    }
    profiles.validate(validated.len())?;

    let mut spec = CommandSpec::new("mkfs.btrfs").arg("-f");
    if let Some(label) = label {
        spec = spec.arg("-L").arg(label);
    }
    spec = spec
        .arg("-d")
        .arg(profiles.data.as_arg())
        .arg("-m")
        .arg(profiles.metadata.as_arg());
    Ok(spec.args(validated))
}

/// 检查 Btrfs 文件系统。
///
/// `btrfs check` 默认是只读的；`--repair` 只应在离线状态下使用，属于高危操作。
pub fn check(device: &str, mode: CheckMode) -> Result<CommandSpec> {
    let device = validate_device_argument(device)?;
    let mut spec = CommandSpec::new("btrfs").arg("check");
    match mode {
        CheckMode::ReadOnly => spec = spec.arg("--readonly"),
        CheckMode::Preen => {
            return Err(Error::Unsupported(
                "btrfs check 没有 preen 模式，请选择只读检查或显式修复".to_owned(),
            ));
        }
        CheckMode::Repair => spec = spec.arg("--repair"),
    }
    Ok(spec.arg(device))
}

/// 容量查询：`btrfs filesystem usage -b`（原始字节，不做单位换算，§19-9）。
///
/// 参数可以是挂载点或设备；挂载点更常用（未挂载时用设备）。
pub fn usage(target: &str) -> Result<CommandSpec> {
    let target = usage_target(target)?;
    Ok(CommandSpec::new("btrfs")
        .arg("filesystem")
        .arg("usage")
        .arg("-b")
        .arg(target))
}

fn usage_target(target: &str) -> Result<&str> {
    if target.starts_with("/dev/") {
        validate_device_argument(target)
    } else {
        validate_mount_argument(target)
    }
}

/// 启动 scrub；`read_only` 对应 `-r`（只校验不修复）。
///
/// `-B` 表示前台运行，便于 Task Manager 直接解析进度而不是轮询。
pub fn scrub_start(target: &str, read_only: bool) -> Result<CommandSpec> {
    let target = usage_target(target)?;
    let mut spec = CommandSpec::new("btrfs")
        .arg("scrub")
        .arg("start")
        .arg("-B");
    if read_only {
        spec = spec.arg("-r");
    }
    Ok(spec.arg(target))
}

/// 查询 scrub 状态。
pub fn scrub_status(target: &str) -> Result<CommandSpec> {
    let target = usage_target(target)?;
    Ok(CommandSpec::new("btrfs")
        .arg("scrub")
        .arg("status")
        .arg(target))
}

/// 取消 scrub。
pub fn scrub_cancel(target: &str) -> Result<CommandSpec> {
    let target = usage_target(target)?;
    Ok(CommandSpec::new("btrfs")
        .arg("scrub")
        .arg("cancel")
        .arg(target))
}

/// Balance 过滤条件。
///
/// 空的 balance（`btrfs balance start` 不带过滤）会重写整个文件系统，
/// 因此这里要求至少给出一个过滤条件或显式 `full`。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BalanceOptions {
    /// `-dusage=<percent>`：只处理数据块使用率低于该值的块组。
    pub data_usage: Option<u8>,
    /// `-musage=<percent>`。
    pub metadata_usage: Option<u8>,
    /// `-dconvert=<profile>`：转换数据 profile。
    pub data_profile: Option<BtrfsProfile>,
    /// `-mconvert=<profile>`。
    pub metadata_profile: Option<BtrfsProfile>,
    /// 显式全量 balance（高危，耗时）。
    pub full: bool,
}

impl BalanceOptions {
    fn is_empty(&self) -> bool {
        self.data_usage.is_none()
            && self.metadata_usage.is_none()
            && self.data_profile.is_none()
            && self.metadata_profile.is_none()
    }
}

/// 启动 balance。
pub fn balance_start(target: &str, options: &BalanceOptions) -> Result<CommandSpec> {
    let target = validate_mount_argument(target)?;
    if options.is_empty() && !options.full {
        return Err(Error::InvalidArgument(
            "balance 必须指定过滤条件，或显式选择 full".to_owned(),
        ));
    }
    let mut spec = CommandSpec::new("btrfs").arg("balance").arg("start");
    if let Some(percent) = options.data_usage {
        spec = spec.arg(format!("-dusage={}", percent.min(100)));
    }
    if let Some(percent) = options.metadata_usage {
        spec = spec.arg(format!("-musage={}", percent.min(100)));
    }
    if let Some(profile) = options.data_profile {
        spec = spec.arg(format!("-dconvert={}", profile.as_arg()));
    }
    if let Some(profile) = options.metadata_profile {
        spec = spec.arg(format!("-mconvert={}", profile.as_arg()));
    }
    Ok(spec.arg(target))
}

/// balance 状态 / 暂停 / 恢复 / 取消。
pub fn balance_status(target: &str) -> Result<CommandSpec> {
    let target = validate_mount_argument(target)?;
    Ok(CommandSpec::new("btrfs")
        .arg("balance")
        .arg("status")
        .arg(target))
}

#[must_use]
pub fn balance_pause(target: &str) -> CommandSpec {
    CommandSpec::new("btrfs")
        .arg("balance")
        .arg("pause")
        .arg(target)
}

#[must_use]
pub fn balance_resume(target: &str) -> CommandSpec {
    CommandSpec::new("btrfs")
        .arg("balance")
        .arg("resume")
        .arg(target)
}

#[must_use]
pub fn balance_cancel(target: &str) -> CommandSpec {
    CommandSpec::new("btrfs")
        .arg("balance")
        .arg("cancel")
        .arg(target)
}

/// 创建子卷。`relative` 相对挂载点，拒绝 `..` 与绝对路径。
pub fn subvolume_create(mount_point: &str, relative: &str) -> Result<CommandSpec> {
    let path = join_under(mount_point, relative)?;
    Ok(CommandSpec::new("btrfs")
        .arg("subvolume")
        .arg("create")
        .arg(path))
}

/// 删除子卷。`commit` 对应 `-c`（立即提交，配合 sync 使用）。
pub fn subvolume_delete(mount_point: &str, relative: &str, commit: bool) -> Result<CommandSpec> {
    let path = join_under(mount_point, relative)?;
    let mut spec = CommandSpec::new("btrfs").arg("subvolume").arg("delete");
    if commit {
        spec = spec.arg("-c");
    }
    Ok(spec.arg(path))
}

/// 列出子卷。
pub fn subvolume_list(mount_point: &str) -> Result<CommandSpec> {
    let mount = validate_mount_argument(mount_point)?;
    Ok(CommandSpec::new("btrfs")
        .arg("subvolume")
        .arg("list")
        .arg(mount))
}

/// 查看子卷详情。
pub fn subvolume_show(mount_point: &str, relative: &str) -> Result<CommandSpec> {
    let path = join_under(mount_point, relative)?;
    Ok(CommandSpec::new("btrfs")
        .arg("subvolume")
        .arg("show")
        .arg(path))
}

/// 创建快照。`read_only` 对应 `-r`（只读快照，推荐用于备份）。
pub fn snapshot(
    source_relative: &str,
    destination_relative: &str,
    read_only: bool,
) -> Result<CommandSpec> {
    for value in [source_relative, destination_relative] {
        if value.trim().is_empty() || value.starts_with('/') || value.split('/').any(|p| p == "..")
        {
            return Err(Error::InvalidArgument(format!(
                "快照路径必须是安全的相对路径：{value}"
            )));
        }
    }
    let mut spec = CommandSpec::new("btrfs").arg("subvolume").arg("snapshot");
    if read_only {
        spec = spec.arg("-r");
    }
    Ok(spec.arg(source_relative).arg(destination_relative))
}

/// 添加设备（高危；§21.3）。
pub fn device_add(mount_point: &str, device: &str) -> Result<CommandSpec> {
    let mount = validate_mount_argument(mount_point)?;
    let device = validate_device_argument(device)?;
    Ok(CommandSpec::new("btrfs")
        .arg("device")
        .arg("add")
        .arg(device)
        .arg(mount))
}

/// 移除设备（高危；§21.3）。
pub fn device_remove(mount_point: &str, device: &str) -> Result<CommandSpec> {
    let mount = validate_mount_argument(mount_point)?;
    let device = validate_device_argument(device)?;
    Ok(CommandSpec::new("btrfs")
        .arg("device")
        .arg("remove")
        .arg(device)
        .arg(mount))
}

/// 移除设备前的冗余评估结果；必须原样展示给用户确认。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RemovalAssessment {
    pub profiles: BtrfsProfiles,
    pub devices_before: usize,
    pub devices_after: usize,
    /// 移除后数据仍然存在的副本数（受剩余设备数限制）。
    pub data_copies_after: u8,
    pub metadata_copies_after: u8,
    /// 是否必须明确警告"可能丢失数据"（RAID0 / Single）。
    pub data_loss_warning: bool,
    /// 移除后冗余是否下降（例如 RAID1 从 2 副本降到 1 份）。
    pub redundancy_lost: bool,
    /// 人类可读的结论，直接展示在确认页。
    pub message: String,
}

/// 评估从当前 `device_count` 块设备中移除一块设备后的冗余。
///
/// 不做任何 I/O；只是对 profile 下限与副本数的静态推演。
pub fn assess_removal(profiles: BtrfsProfiles, device_count: usize) -> Result<RemovalAssessment> {
    if device_count < 2 {
        return Err(Error::InvalidArgument(
            "只有 1 块设备的 Btrfs 无法移除设备".to_owned(),
        ));
    }
    let devices_after = device_count - 1;
    let data_copies_after = profiles.data.copies().min(devices_after as u8);
    let metadata_copies_after = profiles.metadata.copies().min(devices_after as u8);
    let redundancy_lost = data_copies_after < profiles.data.copies()
        || metadata_copies_after < profiles.metadata.copies();
    let data_loss_warning = profiles.data.is_data_loss_risk();
    // 移除设备本身是允许的（Btrfs 会进入 degraded 状态），但必须把剩余冗余展示清楚，
    // 由用户在二次认证前自行判断；不在这一层擅自拒绝。
    let message = if data_loss_warning {
        format!(
            "警告：Data profile 为 {}，没有冗余，移除设备或任一设备损坏都会导致数据丢失。",
            profiles.data
        )
    } else if redundancy_lost {
        format!(
            "警告：移除后仅剩 {devices_after} 块设备，冗余下降：Data {}（{data_copies_after} 副本），\
             Metadata {}（{metadata_copies_after} 副本）。",
            profiles.data, profiles.metadata
        )
    } else {
        format!(
            "移除后剩余 {devices_after} 块设备：Data {}（{data_copies_after} 副本），\
             Metadata {}（{metadata_copies_after} 副本）。",
            profiles.data, profiles.metadata
        )
    };
    Ok(RemovalAssessment {
        profiles,
        devices_before: device_count,
        devices_after,
        data_copies_after,
        metadata_copies_after,
        data_loss_warning,
        redundancy_lost,
        message,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn devices(count: usize) -> Vec<String> {
        (0..count)
            .map(|index| format!("/dev/disk/by-id/ata-demo-{index}"))
            .collect()
    }

    #[test]
    fn mkfs_keeps_data_and_metadata_profiles_separate() {
        let profiles = BtrfsProfiles::new(BtrfsProfile::Raid1, BtrfsProfile::Raid1C3);
        let spec = mkfs(&devices(3), Some("pool"), profiles).expect("mkfs");
        assert_eq!(
            spec.to_display(),
            "mkfs.btrfs -f -L pool -d raid1 -m raid1c3 \
             /dev/disk/by-id/ata-demo-0 /dev/disk/by-id/ata-demo-1 /dev/disk/by-id/ata-demo-2"
        );
    }

    #[test]
    fn mkfs_rejects_insufficient_devices() {
        let profiles = BtrfsProfiles::new(BtrfsProfile::Raid10, BtrfsProfile::Raid1);
        let error = mkfs(&devices(2), None, profiles).expect_err("too few");
        assert!(matches!(
            error,
            Error::InsufficientDevices {
                required: 4,
                actual: 2,
                ..
            }
        ));
    }

    #[test]
    fn mkfs_rejects_empty_device_list() {
        assert!(mkfs(&[], None, BtrfsProfiles::single()).is_err());
    }

    #[test]
    fn single_device_pool_uses_single_profile() {
        let spec = mkfs(&devices(1), None, BtrfsProfiles::single()).expect("mkfs");
        assert_eq!(
            spec.to_display(),
            "mkfs.btrfs -f -d single -m single /dev/disk/by-id/ata-demo-0"
        );
    }

    #[test]
    fn check_modes_are_mapped_or_rejected() {
        let readonly = check("/dev/sdb1", CheckMode::ReadOnly).expect("check");
        assert_eq!(readonly.to_display(), "btrfs check --readonly /dev/sdb1");
        let repair = check("/dev/sdb1", CheckMode::Repair).expect("check");
        assert!(repair.has_flag("--repair"));
        assert!(check("/dev/sdb1", CheckMode::Preen).is_err());
    }

    #[test]
    fn usage_accepts_mount_point_or_device() {
        let spec = usage("/mnt/pool").expect("usage");
        assert_eq!(spec.to_display(), "btrfs filesystem usage -b /mnt/pool");
        let spec = usage("/dev/sdb").expect("usage");
        assert_eq!(spec.to_display(), "btrfs filesystem usage -b /dev/sdb");
        assert!(usage("relative/path").is_err());
    }

    #[test]
    fn scrub_read_only_adds_flag() {
        let spec = scrub_start("/mnt/pool", true).expect("scrub");
        assert_eq!(spec.to_display(), "btrfs scrub start -B -r /mnt/pool");
        let spec = scrub_start("/mnt/pool", false).expect("scrub");
        assert!(!spec.has_flag("-r"));
    }

    #[test]
    fn balance_requires_a_filter_or_full() {
        let options = BalanceOptions::default();
        assert!(balance_start("/mnt/pool", &options).is_err());

        let options = BalanceOptions {
            data_usage: Some(50),
            metadata_usage: Some(75),
            ..BalanceOptions::default()
        };
        let spec = balance_start("/mnt/pool", &options).expect("balance");
        assert_eq!(
            spec.to_display(),
            "btrfs balance start -dusage=50 -musage=75 /mnt/pool"
        );

        let options = BalanceOptions {
            data_profile: Some(BtrfsProfile::Raid1C3),
            full: true,
            ..BalanceOptions::default()
        };
        let spec = balance_start("/mnt/pool", &options).expect("balance");
        assert_eq!(
            spec.to_display(),
            "btrfs balance start -dconvert=raid1c3 /mnt/pool"
        );
    }

    #[test]
    fn subvolume_paths_stay_inside_mount_point() {
        let spec = subvolume_create("/mnt/pool", "media/photos").expect("create");
        assert_eq!(
            spec.to_display(),
            "btrfs subvolume create /mnt/pool/media/photos"
        );
        assert!(subvolume_create("/mnt/pool", "../escape").is_err());
        assert!(subvolume_delete("/mnt/pool", "/abs", false).is_err());
    }

    #[test]
    fn snapshots_can_be_read_only() {
        let spec = snapshot("media", "snapshots/media-1", true).expect("snapshot");
        assert_eq!(
            spec.to_display(),
            "btrfs subvolume snapshot -r media snapshots/media-1"
        );
        assert!(snapshot("media", "../bad", true).is_err());
    }

    #[test]
    fn device_add_and_remove_are_explicit_commands() {
        let add = device_add("/mnt/pool", "/dev/disk/by-id/ata-new").expect("add");
        assert_eq!(
            add.to_display(),
            "btrfs device add /dev/disk/by-id/ata-new /mnt/pool"
        );
        let remove = device_remove("/mnt/pool", "/dev/disk/by-id/ata-old").expect("remove");
        assert_eq!(
            remove.to_display(),
            "btrfs device remove /dev/disk/by-id/ata-old /mnt/pool"
        );
    }

    #[test]
    fn removing_from_single_or_raid0_warns_data_loss() {
        let assessment = assess_removal(BtrfsProfiles::single(), 2).expect("assessment");
        assert!(assessment.data_loss_warning);
        assert!(assessment.message.contains("数据丢失"));
        assert_eq!(assessment.data_copies_after, 1);

        let assessment = assess_removal(
            BtrfsProfiles::new(BtrfsProfile::Single, BtrfsProfile::Raid1),
            2,
        )
        .expect("assessment");
        assert!(assessment.data_loss_warning);
        // 剩余 1 块设备时 Metadata RAID1 只剩 1 份。
        assert_eq!(assessment.metadata_copies_after, 1);
        assert!(assessment.redundancy_lost);
    }

    #[test]
    fn removing_below_profile_minimum_warns_about_lost_redundancy() {
        let profiles = BtrfsProfiles::new(BtrfsProfile::Raid1, BtrfsProfile::Raid1);
        let assessment = assess_removal(profiles, 2).expect("allowed but degraded");
        assert!(!assessment.data_loss_warning);
        assert!(assessment.redundancy_lost);
        assert_eq!(assessment.data_copies_after, 1);
        assert!(assessment.message.contains("冗余下降"));

        let assessment = assess_removal(profiles, 3).expect("ok");
        assert!(!assessment.data_loss_warning);
        assert!(!assessment.redundancy_lost);
        assert!(assessment.message.contains("剩余 2 块设备"));
    }
}
