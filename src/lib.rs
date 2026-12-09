//! ovoNAS 存储纯逻辑层（§16 / P2）。
//!
//! 本 crate 的定位是**纯逻辑 + 纯数据**：
//! - 只读取 `/sys`、`/proc`、`/dev/disk` 等只读信息；
//! - 只构造 [`CommandSpec`]（程序名 + 参数），**不执行**任何命令；
//! - 不做授权判断的最终裁决：安全等级只是判定结果，Root Helper 必须独立重新判定
//!   （§4.6 / §21.3）。
//!
//! 模块：
//! - [`device`]：块设备发现、分区、SMART 报告模型与命令参数；
//! - [`filesystem`]：ext4 / Btrfs 的 mkfs、check、usage、scrub、balance、子卷、快照；
//! - [`mount`]：`/proc/self/mountinfo` 解析与挂载查询；
//! - [`pool`]：存储池模型与设备对账（设备缺失不自动改写成员）；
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
        BlockDevice, DeviceKind, Partition, StableDeviceId, StableIdKind, Transport, discover_all,
    };
    pub use crate::error::{Error, Result};
    pub use crate::filesystem::{
        BtrfsProfile, BtrfsProfiles, CheckMode, CommandSpec, FilesystemKind, MkfsPlan,
    };
    pub use crate::host::{HostFs, RealHost};
    pub use crate::mount::MountEntry;
    pub use crate::pool::{
        Pool, PoolId, PoolObservation, PoolReconciliation, PoolStatus, reconcile,
    };
    pub use crate::safety::{ProtectionReport, SafetyLevel, classify, system_footprint};
}
