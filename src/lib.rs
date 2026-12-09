//! ovoNAS 存储纯逻辑层（§4 / §16 / ADR-0013）。
//!
//! 本 crate 的定位是**纯逻辑 + 命令构造**：
//! - 只读取 `/sys`、`/proc`、`/dev/disk` 等只读信息，解析 `smartctl -j` 文本；
//! - 只构造 [`CommandSpec`]（程序名 + 参数），**不执行**任何命令、没有 `unsafe`、不依赖硬件；
//! - 不做授权判断的最终裁决：安全等级只是判定结果，Root Helper 必须独立重新判定
//!   （§4.6 / §21.3）。
//!
//! 模块：
//! - [`device`]：块设备/分区发现、稳定标识、SMART 报告解析与命令参数；
//! - [`filesystem`]：ext4 / Btrfs 的 mkfs、check、usage、scrub、balance、子卷、快照、
//!   profile 校验、容量估算、wipefs/写零；
//! - [`mount`]：`/proc/self/mountinfo`、`/etc/fstab` 解析与 mount/umount 命令；
//! - [`pool`]：存储池模型、设备对账、创建/导入/卸载/销毁/清空的操作计划；
//! - [`safety`]：系统盘三级保护判定（只判定、不授权）；
//! - [`host`]：只读宿主机视图，测试接缝；
//! - [`error`]：与 `ovonas_common::error::codes` 对齐的错误模型。

pub mod device;
pub mod error;
pub mod filesystem;
pub mod host;
pub mod mount;
pub mod pool;
pub mod safety;

pub use error::{Error, Result};
pub use filesystem::CommandSpec;
pub use host::{HostFs, RealHost};

/// 本 crate 的便捷 prelude，避免下游重复导入。
pub mod prelude {
    pub use crate::device::{
        BlockDevice, DeviceKind, Partition, SmartHealth, SmartReport, StableDeviceId, StableIdKind,
        Transport, discover_all, parse_smartctl_json, smartctl_args,
    };
    pub use crate::error::{Error, Result};
    pub use crate::filesystem::{
        BtrfsProfile, BtrfsProfiles, BtrfsUsage, CapacityEstimate, CheckMode, CommandSpec,
        FilesystemKind, WipeLevel, estimate_capacity, parse_btrfs_usage, wipe_steps,
    };
    pub use crate::host::{HostFs, RealHost};
    pub use crate::mount::{FstabEntry, MountEntry, mount_command, parse_fstab, umount_command};
    pub use crate::pool::{
        CreatePoolPlan, DestroyPoolPlan, ImportPoolPlan, MountPlan, Pool, PoolId, PoolObservation,
        PoolReconciliation, PoolStatus, ScrubPlan, UnmountPlan, WipePlan, reconcile,
    };
    pub use crate::safety::{
        ProtectionReport, SafetyAssessment, SafetyLevel, assess, classify, system_footprint,
    };
}
