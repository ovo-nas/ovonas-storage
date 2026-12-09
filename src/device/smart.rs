//! SMART 报告模型、`smartctl -j` 解析与命令参数构造。
//!
//! 本模块**不执行**任何命令。Helper 执行 `smartctl -j` 后把 JSON 文本交给
//! [`parse_smartctl_json`]，Core 只做展示与告警。
//!
//! 设计约定：
//! - ATA 与 NVMe 的字段差异很大，统一到少数"跨设备有意义"的指标上
//!   （健康结论、温度、通电时间、坏道/校验错误、NVMe 磨损与介质错误）；
//! - **容错优先**：字段缺失、类型异常（数字写成字符串、值是 null、数组里混入
//!   非对象）都只导致对应字段为 `None`，绝不 panic；
//! - 原始 JSON 原样保存，便于排障与前端展开。

use chrono::{DateTime, Utc};
use serde_json::Value;

use crate::error::{Error, Result};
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

    /// 是否明确不健康（只有 `Failed` 返回 `true`）。
    #[must_use]
    pub fn is_failing(self) -> bool {
        matches!(self, Self::Failed)
    }
}

/// 单条 SMART 属性（SATA 的 vendor attribute 或 NVMe 的单个指标）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SmartAttribute {
    pub id: u16,
    pub name: String,
    /// 归一化值（ATA 的 `value`）。
    pub value: Option<u64>,
    pub worst: Option<u64>,
    pub threshold: Option<u64>,
    /// 原始数值（ATA `raw.value`），坏道计数等以它为准。
    pub raw_value: Option<u64>,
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
    /// ATA 属性 5：重映射扇区数。
    pub reallocated_sector_ct: Option<u64>,
    /// ATA 属性 197：当前待映射扇区数。
    pub current_pending_sector: Option<u64>,
    /// ATA 属性 198：离线不可修复扇区数。
    pub offline_uncorrectable: Option<u64>,
    /// ATA 属性 199：UDMA CRC 错误数（通常是线缆/接口问题）。
    pub crc_errors: Option<u64>,
    /// NVMe：已消耗寿命百分比。
    pub percentage_used: Option<u64>,
    /// NVMe：介质错误数。
    pub media_errors: Option<u64>,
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
            reallocated_sector_ct: None,
            current_pending_sector: None,
            offline_uncorrectable: None,
            crc_errors: None,
            percentage_used: None,
            media_errors: None,
            attributes: Vec::new(),
            raw: None,
            captured_at: None,
        }
    }

    /// 是否存在需要提醒用户的坏道/介质错误计数。
    #[must_use]
    pub fn has_surface_errors(&self) -> bool {
        self.reallocated_sector_ct.unwrap_or(0) > 0
            || self.current_pending_sector.unwrap_or(0) > 0
            || self.offline_uncorrectable.unwrap_or(0) > 0
            || self.media_errors.unwrap_or(0) > 0
    }

    /// 是否有 CRC/接口错误（提示检查线缆、背板或接口）。
    #[must_use]
    pub fn has_crc_errors(&self) -> bool {
        self.crc_errors.unwrap_or(0) > 0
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

/// `smartctl` 的 JSON 报告参数（健康 + 属性）。
///
/// 单独暴露参数列表，方便 Helper 在自己的命令白名单里按参数逐项校验。
pub fn smartctl_args(device: &str) -> Result<Vec<String>> {
    let device = validate_device_argument(device)?;
    Ok(vec![
        "-H".to_owned(),
        "-A".to_owned(),
        "-j".to_owned(),
        device.to_owned(),
    ])
}

/// 健康状态 + 基本属性：`smartctl -H -A -j <device>`。
pub fn smartctl_report(device: &str) -> Result<CommandSpec> {
    Ok(CommandSpec::new("smartctl").args(smartctl_args(device)?))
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

/// 解析 `smartctl -j` 的输出（ATA / NVMe 子集）。
///
/// 只有"不是 JSON 对象"才返回错误；对象内部字段异常一律降级为 `None`。
pub fn parse_smartctl_json(text: &str) -> Result<SmartReport> {
    let value: Value = serde_json::from_str(text).map_err(|error| Error::Parse {
        path: "smartctl -j".to_owned(),
        detail: format!("不是合法 JSON：{error}"),
    })?;
    if !value.is_object() {
        return Err(Error::Parse {
            path: "smartctl -j".to_owned(),
            detail: "顶层不是 JSON 对象".to_owned(),
        });
    }
    Ok(report_from_value(&value, text))
}

fn report_from_value(value: &Value, text: &str) -> SmartReport {
    let attributes = parse_ata_attributes(value);
    let device = pointer_string(value, "/device/name")
        .or_else(|| pointer_string(value, "/device/info_name"))
        .unwrap_or_default();
    let health = parse_health(value);
    let temperature = pointer_i32(value, "/temperature/current")
        .or_else(|| pointer_i32(value, "/nvme_smart_health_information_log/temperature"))
        .or_else(|| {
            // 属性 194 的归一化值不是温度，必须以 raw 为准。
            attribute_raw(&attributes, &[194], &["Temperature_Celsius"])
                .and_then(|value| i32::try_from(value).ok())
        });

    SmartReport {
        device,
        model: pointer_string(value, "/model_name")
            .or_else(|| pointer_string(value, "/scsi_model_name"))
            .or_else(|| pointer_string(value, "/device/model_name")),
        serial: pointer_string(value, "/serial_number")
            .or_else(|| pointer_string(value, "/scsi_serial_number")),
        health,
        temperature_celsius: temperature,
        power_on_hours: pointer_u64(value, "/power_on_time/hours"),
        reallocated_sector_ct: attribute_raw(
            &attributes,
            &[5],
            &["Reallocated_Sector_Ct", "Reallocated_Sector_Count"],
        ),
        current_pending_sector: attribute_raw(
            &attributes,
            &[197],
            &["Current_Pending_Sector", "Current_Pending_Sector_Count"],
        ),
        offline_uncorrectable: attribute_raw(
            &attributes,
            &[198],
            &["Offline_Uncorrectable", "Offline_Uncorrectable_Count"],
        ),
        crc_errors: attribute_raw(
            &attributes,
            &[199],
            &["UDMA_CRC_Error_Count", "CRC_Error_Count"],
        ),
        percentage_used: pointer_u64(value, "/nvme_smart_health_information_log/percentage_used"),
        media_errors: pointer_u64(value, "/nvme_smart_health_information_log/media_errors"),
        attributes,
        raw: Some(text.to_owned()),
        captured_at: None,
    }
}

fn parse_health(value: &Value) -> SmartHealth {
    match value.pointer("/smart_status/passed") {
        Some(Value::Bool(true)) => return SmartHealth::Passed,
        Some(Value::Bool(false)) => return SmartHealth::Failed,
        Some(Value::String(text)) if text.eq_ignore_ascii_case("true") => {
            return SmartHealth::Passed;
        }
        Some(Value::String(text)) if text.eq_ignore_ascii_case("false") => {
            return SmartHealth::Failed;
        }
        _ => {}
    }
    match value
        .pointer("/smart_status/string")
        .and_then(Value::as_str)
    {
        Some(text) if text.eq_ignore_ascii_case("passed") => SmartHealth::Passed,
        Some(text) if text.eq_ignore_ascii_case("failed") => SmartHealth::Failed,
        _ => SmartHealth::Unknown,
    }
}

fn parse_ata_attributes(value: &Value) -> Vec<SmartAttribute> {
    let Some(table) = value
        .pointer("/ata_smart_attributes/table")
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    let mut attributes = Vec::new();
    for entry in table {
        let Some(object) = entry.as_object() else {
            continue;
        };
        let Some(id) = object
            .get("id")
            .and_then(as_u64)
            .and_then(|value| u16::try_from(value).ok())
        else {
            continue;
        };
        let name = object
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let raw_field = object.get("raw");
        let raw_value = raw_field
            .and_then(|raw| {
                if raw.is_object() {
                    raw.get("value")
                } else {
                    Some(raw)
                }
            })
            .and_then(as_u64);
        let raw = raw_field
            .and_then(|raw| raw.get("string").and_then(Value::as_str))
            .map(str::to_owned)
            .or_else(|| raw_field.and_then(Value::as_str).map(str::to_owned))
            .or_else(|| raw_value.map(|value| value.to_string()));
        attributes.push(SmartAttribute {
            id,
            name,
            value: object.get("value").and_then(as_u64),
            worst: object.get("worst").and_then(as_u64),
            threshold: object
                .get("thresh")
                .or_else(|| object.get("threshold"))
                .and_then(as_u64),
            raw_value,
            raw,
        });
    }
    attributes
}

fn find_attribute<'a>(
    attributes: &'a [SmartAttribute],
    ids: &[u16],
    names: &[&str],
) -> Option<&'a SmartAttribute> {
    attributes.iter().find(|attribute| {
        ids.contains(&attribute.id)
            || names
                .iter()
                .any(|name| attribute.name.eq_ignore_ascii_case(name))
    })
}

fn attribute_raw(attributes: &[SmartAttribute], ids: &[u16], names: &[&str]) -> Option<u64> {
    find_attribute(attributes, ids, names)
        .and_then(|attribute| attribute.raw_value.or(attribute.value))
}

fn pointer_string(value: &Value, path: &str) -> Option<String> {
    value
        .pointer(path)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

fn pointer_u64(value: &Value, path: &str) -> Option<u64> {
    value.pointer(path).and_then(as_u64)
}

fn pointer_i32(value: &Value, path: &str) -> Option<i32> {
    value.pointer(path).and_then(as_i32)
}

/// 宽容地读取无符号整数：数字、整数值浮点、十进制字符串都接受。
fn as_u64(value: &Value) -> Option<u64> {
    match value {
        Value::Number(number) => number
            .as_u64()
            .or_else(|| number.as_i64().and_then(|value| u64::try_from(value).ok()))
            .or_else(|| {
                number.as_f64().and_then(|value| {
                    if value.is_finite() && value >= 0.0 && value.fract() == 0.0 {
                        // 避免 `as` 转换；整数值浮点按十进制整数重新解析。
                        format!("{value:.0}").parse::<u64>().ok()
                    } else {
                        None
                    }
                })
            }),
        Value::String(text) => parse_leading_u64(text),
        _ => None,
    }
}

fn as_i32(value: &Value) -> Option<i32> {
    match value {
        Value::Number(number) => number.as_i64().and_then(|value| i32::try_from(value).ok()),
        Value::String(text) => text.trim().parse::<i32>().ok(),
        _ => None,
    }
}

/// 取字符串开头的一个十进制整数（兼容 `"12 errors"` 这类厂商写法）。
fn parse_leading_u64(text: &str) -> Option<u64> {
    let token = text
        .trim()
        .split(|ch: char| ch.is_whitespace() || ch == '(')
        .next()?;
    token.parse::<u64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ATA_FIXTURE: &str = r#"{
        "device": {"name": "/dev/sda", "type": "sat", "protocol": "ATA"},
        "model_name": "WDC WD40EFRX-68N32N0",
        "serial_number": "WD-WCC7K0ABCDEF",
        "smart_status": {"passed": true},
        "temperature": {"current": 37},
        "power_on_time": {"hours": 12345},
        "ata_smart_attributes": {"table": [
            {"id": 5, "name": "Reallocated_Sector_Ct", "value": 100, "worst": 100,
             "thresh": 10, "raw": {"value": 0, "string": "0"}},
            {"id": 194, "name": "Temperature_Celsius", "value": 63, "worst": 45,
             "thresh": 0, "raw": {"value": 37, "string": "37"}},
            {"id": 197, "name": "Current_Pending_Sector", "value": 100, "worst": 100,
             "thresh": 0, "raw": {"value": 2, "string": "2"}},
            {"id": 198, "name": "Offline_Uncorrectable", "value": 100, "worst": 100,
             "thresh": 0, "raw": {"value": 3, "string": "3"}},
            {"id": 199, "name": "UDMA_CRC_Error_Count", "value": 200, "worst": 200,
             "thresh": 0, "raw": {"value": 7, "string": "7"}}
        ]}
    }"#;

    const NVME_FIXTURE: &str = r#"{
        "device": {"name": "/dev/nvme0", "type": "nvme", "protocol": "NVMe"},
        "model_name": "Samsung SSD 980 PRO 1TB",
        "serial_number": "S64DNE0R123456",
        "smart_status": {"passed": true},
        "temperature": {"current": 41},
        "power_on_time": {"hours": 900},
        "nvme_smart_health_information_log": {
            "critical_warning": 0,
            "temperature": 41,
            "percentage_used": 3,
            "media_errors": 0,
            "num_err_log_entries": 2
        }
    }"#;

    #[test]
    fn parses_ata_report() {
        let report = parse_smartctl_json(ATA_FIXTURE).expect("parse");
        assert_eq!(report.device, "/dev/sda");
        assert_eq!(report.model.as_deref(), Some("WDC WD40EFRX-68N32N0"));
        assert_eq!(report.serial.as_deref(), Some("WD-WCC7K0ABCDEF"));
        assert_eq!(report.health, SmartHealth::Passed);
        assert_eq!(report.temperature_celsius, Some(37));
        assert_eq!(report.power_on_hours, Some(12345));
        assert_eq!(report.reallocated_sector_ct, Some(0));
        assert_eq!(report.current_pending_sector, Some(2));
        assert_eq!(report.offline_uncorrectable, Some(3));
        assert_eq!(report.crc_errors, Some(7));
        assert_eq!(report.percentage_used, None);
        assert_eq!(report.media_errors, None);
        assert_eq!(report.attributes.len(), 5);
        assert!(report.has_surface_errors());
        assert!(report.has_crc_errors());
        assert!(report.raw.is_some());
    }

    #[test]
    fn parses_nvme_report() {
        let report = parse_smartctl_json(NVME_FIXTURE).expect("parse");
        assert_eq!(report.device, "/dev/nvme0");
        assert_eq!(report.health, SmartHealth::Passed);
        assert_eq!(report.temperature_celsius, Some(41));
        assert_eq!(report.power_on_hours, Some(900));
        assert_eq!(report.percentage_used, Some(3));
        assert_eq!(report.media_errors, Some(0));
        assert!(!report.has_surface_errors());
        assert!(report.attributes.is_empty());
    }

    #[test]
    fn missing_fields_and_wrong_types_do_not_panic() {
        let fixture = r#"{
            "device": {"name": 17},
            "smart_status": {"passed": "maybe"},
            "temperature": {"current": "hot"},
            "power_on_time": {"hours": -5},
            "ata_smart_attributes": {"table": [
                {"id": "five", "name": 5},
                {"id": 5, "raw": {"value": "12 errors", "string": "12 errors"}},
                null,
                42
            ]},
            "nvme_smart_health_information_log": {
                "percentage_used": 1.5,
                "media_errors": "n/a"
            }
        }"#;
        let report = parse_smartctl_json(fixture).expect("tolerant");
        assert_eq!(report.device, "");
        assert_eq!(report.health, SmartHealth::Unknown);
        assert_eq!(report.temperature_celsius, None);
        assert_eq!(report.power_on_hours, None);
        assert_eq!(report.reallocated_sector_ct, Some(12));
        assert_eq!(report.percentage_used, None);
        assert_eq!(report.media_errors, None);
        assert_eq!(report.attributes.len(), 1);
    }

    #[test]
    fn temperature_falls_back_to_attribute_raw() {
        let report = parse_smartctl_json(
            r#"{"ata_smart_attributes": {"table": [
                {"id": 194, "name": "Temperature_Celsius", "value": 63,
                 "raw": {"value": 37, "string": "37"}}
            ]}}"#,
        )
        .expect("parse");
        // 归一化值 63 不是温度，必须取 raw.value = 37。
        assert_eq!(report.temperature_celsius, Some(37));
    }

    #[test]
    fn failed_health_is_reported() {
        let report = parse_smartctl_json(r#"{"smart_status": {"passed": false}}"#).expect("parse");
        assert_eq!(report.health, SmartHealth::Failed);
        assert!(report.health.is_failing());
    }

    #[test]
    fn invalid_json_is_an_error_but_empty_object_is_not() {
        assert!(parse_smartctl_json("not json").is_err());
        assert!(parse_smartctl_json("[]").is_err());
        let report = parse_smartctl_json("{}").expect("empty");
        assert_eq!(report.health, SmartHealth::Unknown);
        assert_eq!(report.device, "");
    }

    #[test]
    fn smartctl_args_are_explicit() {
        let args = smartctl_args("/dev/disk/by-id/ata-demo").expect("args");
        assert_eq!(
            args,
            vec![
                "-H".to_owned(),
                "-A".to_owned(),
                "-j".to_owned(),
                "/dev/disk/by-id/ata-demo".to_owned()
            ]
        );
        assert!(smartctl_args("sda").is_err());
    }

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
        assert!(!report.has_surface_errors());
    }
}
