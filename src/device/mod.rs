//! 设备层：发现、分区、SMART。
//!
//! 全部为只读逻辑：读取 sysfs / udev 链接，构造命令参数，不触碰设备内容。

pub mod discovery;
pub mod partition;
pub mod smart;

pub use discovery::{
    BlockDevice, DeviceKind, StableDeviceId, StableIdKind, Transport, by_id_links, discover,
    discover_all, resolve_by_id,
};
pub use partition::Partition;
pub use smart::{SelfTestKind, SmartAttribute, SmartHealth, SmartReport};
