//! SMART 只读报告模型 + `smartctl` 命令参数构造。
//!
//! 本模块**不执行**任何命令，也不解析真实输出（解析在后续 P2 任务中补充）。
//! Helper 执行 `smartctl -j` 后把 JSON 映射到 [`SmartReport`]，Core 只做展示。
//!
//! 注意：NVMe 与 SATA 的属性差异很大，因此属性列表保持"原样透传"结构，
//! 不做跨设备统一编号，避免误读。

use chrono::{DateTime, Utc};

use crate::error::Result;
use crate::filesystem::common::{CommandSpec, validate_device_argument};

/// 设备自检结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmartHealth {
    Passed,
    Failed,
    Unknown,
}

impl SmartHealth {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
        }
    }
}

/// 单条 SMART 属性（SATA 的 vendor attribute 或 NVMe 的单个指标）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SmartAttribute {
    pub id: u16,
    pub name: String,
    pub value: Option<u64>,
    pub worst: Option<u64>,
    pub threshold: Option<u64>,
    /// 原始值字符串（不同厂商编码不同，原样展示）。
    pub raw: Option<String>,
}

/// SMART 报告。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SmartReport {
    pub device: String,
    pub model: Option<String>,
    pub serial: Option<String>,
    pub health: SmartHealth,
    pub temperature_celsius: Option<i32>,
    pub power_on_hours: Option<u64>,
    pub attributes: Vec<SmartAttribute>,
    /// 原始 JSON（排障用，前端默认折叠）。
    pub raw: Option<String>,
    pub captured_at: Option<DateTime<Utc>>,
}

impl SmartReport {
    /// 只读展示用的空报告；设备不支持 SMART 时使用。
    #[must_use]
    pub fn unsupported(device: impl Into<String>) -> Self {
        Self {
            device: device.into(),
            model: None,
            serial: None,
            health: SmartHealth::Unknown,
            temperature_celsius: None,
            power_on_hours: None,
            attributes: Vec::new(),
            raw: None,
            captured_at: None,
        }
    }
}

/// 自检类型（`smartctl -t`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelfTestKind {
    Short,
    Long,
    Conveyance,
}

impl SelfTestKind {
    #[must_use]
    pub fn as_arg(self) -> &'static str {
        match self {
            Self::Short => "short",
            Self::Long => "long",
            Self::Conveyance => "conveyance",
        }
    }
}

/// 健康状态 + 基本属性：`smartctl -H -A -j <device>`。
pub fn smartctl_report(device: &str) -> Result<CommandSpec> {
    let device = validate_device_argument(device)?;
    Ok(CommandSpec::new("smartctl")
        .arg("-H")
        .arg("-A")
        .arg("-j")
        .arg(device))
}

/// 仅健康状态（轻量、可频繁调用）：`smartctl -H -j <device>`。
pub fn smartctl_health(device: &str) -> Result<CommandSpec> {
    let device = validate_device_argument(device)?;
    Ok(CommandSpec::new("smartctl").arg("-H").arg("-j").arg(device))
}

/// 发起自检：`smartctl -t <kind> -j <device>`。
///
/// 自检本身不破坏数据，但会占用磁盘 I/O，调用方应放到 Task Manager 里执行。
pub fn smartctl_selftest(device: &str, kind: SelfTestKind) -> Result<CommandSpec> {
    let device = validate_device_argument(device)?;
    Ok(CommandSpec::new("smartctl")
        .arg("-t")
        .arg(kind.as_arg())
        .arg("-j")
        .arg(device))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_command_is_read_only_and_json() {
        let spec = smartctl_report("/dev/disk/by-id/ata-demo").expect("command");
        assert_eq!(
            spec.to_display(),
            "smartctl -H -A -j /dev/disk/by-id/ata-demo"
        );
    }

    #[test]
    fn health_and_selftest_commands_differ() {
        let health = smartctl_health("/dev/sda").expect("health");
        assert_eq!(health.to_display(), "smartctl -H -j /dev/sda");
        let test = smartctl_selftest("/dev/sda", SelfTestKind::Long).expect("test");
        assert_eq!(test.to_display(), "smartctl -t long -j /dev/sda");
    }

    #[test]
    fn rejects_non_device_paths() {
        assert!(smartctl_report("/dev/../etc/passwd").is_err());
        assert!(smartctl_report("sda").is_err());
    }

    #[test]
    fn unsupported_report_is_unknown() {
        let report = SmartReport::unsupported("/dev/sda");
        assert_eq!(report.health, SmartHealth::Unknown);
        assert!(report.attributes.is_empty());
    }
}
