//! 磁盘清空的两级命令构造（§21.3 / ADR-0013）。
//!
//! - **签名擦除（`wipefs`）**：默认级别，速度快；只删除分区表/文件系统签名，
//!   数据仍可能通过取证恢复；
//! - **完全清零（`dd`）**：可选的高危级别，适用于转手/报废；数 TB 设备可能耗时数小时，
//!   必须走 Task Manager 进度与二次认证。
//!
//! 两级都必须以稳定标识作为目标，拒绝 `/dev/sdX`；本模块只构造命令，不执行。

use crate::error::{Error, Result};
use crate::filesystem::common::{CommandSpec, validate_authorization_target};

/// 清空级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WipeLevel {
    /// 只擦除签名（分区表、文件系统魔数）。
    Signatures,
    /// 先擦签名，再整盘写零。
    FullZero,
}

impl WipeLevel {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Signatures => "signatures",
            Self::FullZero => "full_zero",
        }
    }

    /// 解析用户输入；未知值报错而不是猜一个更危险/更宽松的级别。
    pub fn from_arg(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "signatures" | "signature" | "wipefs" => Ok(Self::Signatures),
            "full_zero" | "zero" | "full" => Ok(Self::FullZero),
            other => Err(Error::InvalidArgument(format!(
                "未知的清空级别：{other}（可选 signatures / full_zero）"
            ))),
        }
    }

    /// 是否属于需要 Task Manager 进度的高危级别。
    #[must_use]
    pub fn is_high_risk(self) -> bool {
        matches!(self, Self::FullZero)
    }
}

impl std::fmt::Display for WipeLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 擦除签名：`wipefs -a <device>`。
///
/// `-a` 擦除所有可见签名（分区表、文件系统、RAID 元数据）。
pub fn wipefs(device: &str) -> Result<CommandSpec> {
    let device = validate_authorization_target(device)?;
    Ok(CommandSpec::new("wipefs").arg("-a").arg(device))
}

/// 整盘写零：`dd if=/dev/zero of=<device> bs=4M status=progress conv=fsync`。
///
/// `conv=fsync` 保证结束时数据落盘；`status=progress` 便于 Task Manager 解析进度。
pub fn zero(device: &str) -> Result<CommandSpec> {
    let device = validate_authorization_target(device)?;
    Ok(CommandSpec::new("dd")
        .arg("if=/dev/zero")
        .arg(format!("of={device}"))
        .arg("bs=4M")
        .arg("status=progress")
        .arg("conv=fsync"))
}

/// 构造某一级别的完整清空步骤。
///
/// - `Signatures`：仅 `wipefs`；
/// - `FullZero`：先 `wipefs`（快速移除签名），再 `dd` 写零。
///
/// 返回 `Vec` 而不是单条命令，是为了让 Helper 按顺序执行、逐步上报进度。
pub fn wipe_steps(device: &str, level: WipeLevel) -> Result<Vec<CommandSpec>> {
    let mut steps = vec![wipefs(device)?];
    if level == WipeLevel::FullZero {
        steps.push(zero(device)?);
    }
    Ok(steps)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_level_only_runs_wipefs() {
        let steps = wipe_steps("/dev/disk/by-id/ata-demo", WipeLevel::Signatures).expect("steps");
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].to_display(), "wipefs -a /dev/disk/by-id/ata-demo");
        assert!(!WipeLevel::Signatures.is_high_risk());
    }

    #[test]
    fn full_zero_level_adds_dd_after_wipefs() {
        let steps = wipe_steps("/dev/disk/by-id/ata-demo", WipeLevel::FullZero).expect("steps");
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0].program, "wipefs");
        assert_eq!(
            steps[1].to_display(),
            "dd if=/dev/zero of=/dev/disk/by-id/ata-demo bs=4M status=progress conv=fsync"
        );
        assert!(WipeLevel::FullZero.is_high_risk());
    }

    #[test]
    fn unstable_device_is_rejected_for_both_levels() {
        assert!(wipe_steps("/dev/sda", WipeLevel::Signatures).is_err());
        assert!(wipe_steps("/dev/nvme0n1", WipeLevel::FullZero).is_err());
        assert!(wipe_steps("/dev/disk/by-uuid/1111", WipeLevel::Signatures).is_ok());
    }

    #[test]
    fn level_parsing_is_explicit() {
        assert_eq!(
            WipeLevel::from_arg("full-zero").expect("parse"),
            WipeLevel::FullZero
        );
        assert_eq!(
            WipeLevel::from_arg("wipefs").expect("parse"),
            WipeLevel::Signatures
        );
        assert!(WipeLevel::from_arg("quick").is_err());
    }
}
