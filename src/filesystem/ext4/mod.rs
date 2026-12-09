//! ext4：单设备存储池（§4.2）。
//!
//! 只构造命令；`mkfs.*` / `e2fsck` 必须由 Root Helper 在重新校验设备身份后执行。

use crate::error::Result;
use crate::filesystem::common::{
    CheckMode, CommandSpec, validate_authorization_target, validate_device_argument,
};

/// 创建 ext4 文件系统。
///
/// 使用 `-F` 是为了允许在已经存在签名/分区的设备上显式创建——这是用户确认后的操作，
/// 但调用方必须在操作计划中展示"将销毁设备上的现有数据"。
/// 设备参数必须是稳定标识（by-id / PARTUUID / UUID / mapper），拒绝 `/dev/sdX`。
pub fn mkfs(device: &str, label: Option<&str>) -> Result<CommandSpec> {
    let device = validate_authorization_target(device)?;
    let mut spec = CommandSpec::new("mkfs.ext4").arg("-F").arg("-q");
    if let Some(label) = label {
        spec = spec.arg("-L").arg(label);
    }
    Ok(spec.arg(device))
}

/// 检查 ext4 文件系统。
///
/// - [`CheckMode::ReadOnly`]：`-n`，不做任何修改；
/// - [`CheckMode::Preen`]：`-p`，自动修复可安全修复的问题，遇需人工判断的问题即退出；
/// - [`CheckMode::Repair`]：`-y`，全部回答 yes，属于高危操作。
///
/// 只读检查允许使用内核名；修复模式必须使用稳定标识（拒绝 `/dev/sdX`）。
pub fn check(device: &str, mode: CheckMode) -> Result<CommandSpec> {
    let device = if mode == CheckMode::Repair {
        validate_authorization_target(device)?
    } else {
        validate_device_argument(device)?
    };
    let mode_flag = match mode {
        CheckMode::ReadOnly => "-n",
        CheckMode::Preen => "-p",
        CheckMode::Repair => "-y",
    };
    Ok(CommandSpec::new("e2fsck")
        .arg("-f")
        .arg(mode_flag)
        .arg(device))
}

/// 容量查询：`dumpe2fs -h` 输出 block count / free blocks，由调用方换算（`-b` 为块大小）。
///
/// 选它而不是 `df` 的原因：`df` 依赖挂载状态，而存储池在未挂载时也必须能展示容量。
pub fn usage(device: &str) -> Result<CommandSpec> {
    let device = validate_device_argument(device)?;
    Ok(CommandSpec::new("dumpe2fs").arg("-h").arg(device))
}

/// 已挂载时的容量查询：`df -B1 ...`（与 Btrfs 共用统一列）。
pub fn df(target: &str) -> Result<CommandSpec> {
    crate::filesystem::common::df_usage(target)
}

/// 修改卷标。
pub fn set_label(device: &str, label: &str) -> Result<CommandSpec> {
    let device = validate_authorization_target(device)?;
    Ok(CommandSpec::new("e2label").arg(device).arg(label))
}

/// 扩展文件系统到设备当前大小（缩小不在支持范围，§4.5 不做自动数据迁移）。
pub fn grow(device: &str) -> Result<CommandSpec> {
    let device = validate_authorization_target(device)?;
    Ok(CommandSpec::new("resize2fs").arg(device))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mkfs_includes_label_and_device() {
        let spec = mkfs("/dev/disk/by-id/ata-demo", Some("data")).expect("mkfs");
        assert_eq!(
            spec.to_display(),
            "mkfs.ext4 -F -q -L data /dev/disk/by-id/ata-demo"
        );
    }

    #[test]
    fn check_modes_map_to_flags() {
        let readonly = check("/dev/sda1", CheckMode::ReadOnly).expect("check");
        assert!(readonly.has_flag("-n"));
        let preen = check("/dev/sda1", CheckMode::Preen).expect("check");
        assert!(preen.has_flag("-p"));
        let repair = check("/dev/disk/by-id/ata-demo1", CheckMode::Repair).expect("check");
        assert!(repair.has_flag("-y"));
        assert_eq!(repair.program, "e2fsck");
        // 修复模式拒绝内核名。
        assert!(check("/dev/sda1", CheckMode::Repair).is_err());
    }

    #[test]
    fn usage_reads_superblock_without_mount() {
        let spec = usage("/dev/sda1").expect("usage");
        assert_eq!(spec.to_display(), "dumpe2fs -h /dev/sda1");
        let spec = df("/mnt/data").expect("df");
        assert_eq!(
            spec.to_display(),
            "df -B1 --output=source,fstype,size,used,avail,target /mnt/data"
        );
    }

    #[test]
    fn rejects_relative_device() {
        assert!(mkfs("sda1", None).is_err());
    }

    #[test]
    fn mkfs_requires_stable_target() {
        // 破坏性操作拒绝内核名，接受 by-id / UUID。
        assert!(mkfs("/dev/sda1", None).is_err());
        assert!(mkfs("/dev/nvme0n1", None).is_err());
        assert!(
            mkfs(
                "/dev/disk/by-uuid/11111111-2222-3333-4444-555555555555",
                None
            )
            .is_ok()
        );
    }
}
