//! 存储层错误模型。
//!
//! 对外暴露的错误码必须与 `ovonas_common::error::codes` 保持一致（§16 / ADR-0007）：
//! Core / Helper 把本 crate 的错误转成 `Problem` 时只做映射，不再重新发明字符串。

use ovonas_common::error::codes;

/// 存储层错误。
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("读取 {path} 失败：{source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("{path} 内容无法解析：{detail}")]
    Parse { path: String, detail: String },

    /// RAID5/6 在第一阶段明确禁用（§4.3）：Btrfs 上游的 RAID5/6 仍有已知的
    /// 写入空洞（write hole）与校验和修复问题，在稳定性得到充分确认前不开放。
    #[error("不支持的 Btrfs profile {profile}：{reason}")]
    UnsupportedProfile {
        profile: String,
        reason: &'static str,
    },

    #[error("未知的 Btrfs profile：{0}")]
    UnknownProfile(String),

    #[error("设备数量不足：{profile} 至少需要 {required} 块设备，实际 {actual} 块")]
    InsufficientDevices {
        profile: &'static str,
        required: usize,
        actual: usize,
    },

    /// 没有 `/dev/disk/by-id` 等稳定标识时拒绝作为授权目标（§21.3：禁止 `/dev/sdX`）。
    #[error("设备 {device} 没有稳定标识，拒绝作为授权目标")]
    DeviceNotStable { device: String },

    #[error("参数不合法：{0}")]
    InvalidArgument(String),

    /// 该文件系统/设备不支持请求的操作（例如 btrfs check 没有 preen 模式）。
    #[error("不支持的操作：{0}")]
    Unsupported(String),

    #[error("存储池记录不合法：{0}")]
    InvalidPool(String),
}

impl Error {
    /// 稳定机器码；用于转成对外 `Problem`。
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io { .. } | Self::Parse { .. } => codes::INTERNAL,
            Self::UnsupportedProfile { .. }
            | Self::UnknownProfile(_)
            | Self::InsufficientDevices { .. }
            | Self::InvalidArgument(_)
            | Self::Unsupported(_)
            | Self::InvalidPool(_) => codes::VALIDATION,
            Self::DeviceNotStable { .. } => codes::STORAGE_DEVICE_UNKNOWN,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;
