//! 块设备发现（只读解析 sysfs / udev，不执行命令、不触碰设备内容）。
//!
//! 数据来源：
//! - `/sys/class/block/*`：设备清单（分区也会出现在这里）；
//! - `/sys/class/block/<dev>/{size,removable,read_only,queue/rotational}`：容量与属性；
//!   老内核/部分虚拟设备把旋转标志放在 `<dev>/rota`，两者都读；
//! - `/sys/class/block/<dev>/{slaves,holders}`：LVM / LUKS / DM / MD 依赖关系；
//! - `/sys/class/block/<dev>/device/{model,serial,vendor}`：型号/序列号（NVMe、USB 可能缺失）；
//! - `/dev/disk/by-id`：反查稳定标识（首选）；
//! - `/dev/disk/by-partuuid`、`/dev/disk/by-uuid`：分区/文件系统稳定标识的次选来源。
//!
//! 稳定标识规则（§4.7 / §21.3）：
//! 1. `/dev/disk/by-id` 优先，内部再按 `wwn` / `nvme-eui` > `ata` / `nvme` >
//!    `scsi` > `usb` / `virtio` / `mmc` 排序；
//! 2. 没有 by-id 时退到 PARTUUID，再退到文件系统 UUID（整盘直接格式化时才会出现）；
//! 3. 仍然没有任何稳定标识的**整盘**，[`BlockDevice::authorization_target`] 返回错误：
//!    `/dev/sdX` 这类内核名会随插拔顺序变化，**禁止**作为授权目标。
//!
//! 本模块只负责"是什么"，不负责"能不能动"：授权与系统盘保护见 [`crate::safety`]。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::device::partition::{self, Partition};
use crate::error::{Error, Result};
use crate::host::HostFs;

const SYS_CLASS_BLOCK: &str = "sys/class/block";
const DEV_DISK_BY_ID: &str = "dev/disk/by-id";
const DEV_DISK_BY_PARTUUID: &str = "dev/disk/by-partuuid";
const DEV_DISK_BY_UUID: &str = "dev/disk/by-uuid";

/// 稳定标识的种类，声明了"可信程度"。
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum StableIdKind {
    /// `/dev/disk/by-id`（WWN / 序列号 / 厂商型号）。
    ById,
    /// `/dev/disk/by-partuuid`（GPT/MBR 分区 UUID）。
    PartUuid,
    /// `/dev/disk/by-uuid`（文件系统 UUID）。
    Uuid,
}

impl StableIdKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ById => "by_id",
            Self::PartUuid => "partuuid",
            Self::Uuid => "uuid",
        }
    }

    /// 对应的 udev 目录（相对根目录）。
    #[must_use]
    pub fn directory(self) -> &'static str {
        match self {
            Self::ById => DEV_DISK_BY_ID,
            Self::PartUuid => DEV_DISK_BY_PARTUUID,
            Self::Uuid => DEV_DISK_BY_UUID,
        }
    }
}

/// 设备/分区的稳定标识。禁止用内核名（`/dev/sdX`）作为授权目标。
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct StableDeviceId {
    kind: StableIdKind,
    value: String,
}

impl StableDeviceId {
    #[must_use]
    pub fn new(kind: StableIdKind, value: impl Into<String>) -> Self {
        Self {
            kind,
            value: value.into(),
        }
    }

    #[must_use]
    pub fn by_id(value: impl Into<String>) -> Self {
        Self::new(StableIdKind::ById, value)
    }

    #[must_use]
    pub fn kind(&self) -> StableIdKind {
        self.kind
    }

    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }

    #[must_use]
    pub fn is_by_id(&self) -> bool {
        self.kind == StableIdKind::ById
    }

    /// `/dev/disk/by-id/<value>` 形式的绝对路径（不保证当前存在）。
    #[must_use]
    pub fn as_path(&self) -> String {
        format!("/{}/{}", self.kind.directory(), self.value)
    }
}

impl std::fmt::Display for StableDeviceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.as_path())
    }
}

/// 设备类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    /// 物理整盘（含 USB 移动盘）。
    Disk,
    /// 设备映射 / MD / 网络块设备（DM、LVM、LUKS、MD、nbd）。
    Virtual,
    /// loop 设备。
    Loop,
    /// 光驱。
    Optical,
}

impl DeviceKind {
    /// 能否作为存储池成员：只有物理整盘可以（虚拟设备由上层关系管理）。
    #[must_use]
    pub fn usable_for_pool(self) -> bool {
        matches!(self, Self::Disk)
    }
}

/// 传输类型；尽力而为。`None` 表示无法判断（展示为 `unknown`）。
///
/// 规格里写作 sata/nvme/usb/virtio/mmc/unknown；SCSI/SAS 单列，因为 by-id 里
/// `scsi-*` 与 `ata-*` 的可信程度不同。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Sata,
    Nvme,
    Usb,
    Virtio,
    Scsi,
    Mmc,
}

impl Transport {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sata => "sata",
            Self::Nvme => "nvme",
            Self::Usb => "usb",
            Self::Virtio => "virtio",
            Self::Scsi => "scsi",
            Self::Mmc => "mmc",
        }
    }
}

/// 传输类型的展示文案；`None` 统一显示 `unknown`。
#[must_use]
pub fn transport_label(transport: Option<Transport>) -> &'static str {
    transport.map_or("unknown", Transport::as_str)
}

/// 一个整盘及其分区。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BlockDevice {
    /// 内核名（`sda` / `nvme0n1` / `dm-0`）。
    pub name: String,
    #[serde(skip)]
    pub dev_path: PathBuf,
    pub kind: DeviceKind,
    pub size_bytes: u64,
    pub removable: bool,
    /// `queue/rotational`（缺失时读 `rota`）。
    pub rotational: Option<bool>,
    /// sysfs `ro`：整盘只读。
    pub read_only: bool,
    pub model: Option<String>,
    pub serial: Option<String>,
    pub vendor: Option<String>,
    pub transport: Option<Transport>,
    /// 本设备依赖的下游设备（`holders`，例如磁盘上的 dm-0）。
    pub holders: Vec<String>,
    /// 本设备依赖的上游设备（`slaves`，例如 dm-0 的 PV 分区）。
    pub slaves: Vec<String>,
    pub partitions: Vec<Partition>,
    /// 首选稳定标识（by-id > PARTUUID > UUID）；没有时为 `None`。
    pub stable_id: Option<StableDeviceId>,
}

impl BlockDevice {
    /// 授权/记录用的稳定标识；没有稳定标识时拒绝（§21.3）。
    pub fn authorization_target(&self) -> Result<&StableDeviceId> {
        self.stable_id
            .as_ref()
            .ok_or_else(|| Error::DeviceNotStable {
                device: self.dev_path.display().to_string(),
            })
    }

    /// 是否是不稳定命名（仅用于展示提示；不能作为授权依据）。
    #[must_use]
    pub fn has_unstable_name(&self) -> bool {
        self.stable_id.is_none()
    }

    /// 能否加入新存储池：物理整盘且当前不是只读。
    #[must_use]
    pub fn usable_for_pool(&self) -> bool {
        self.kind.usable_for_pool() && !self.read_only
    }

    /// 传输类型的展示文案。
    #[must_use]
    pub fn transport_label(&self) -> &'static str {
        transport_label(self.transport)
    }

    /// 型号 + 序列号的一行摘要，用于确认页展示。
    #[must_use]
    pub fn summary(&self) -> String {
        let model = self.model.as_deref().unwrap_or("未知型号");
        match &self.serial {
            Some(serial) => format!("{model}（序列号 {serial}）"),
            None => model.to_owned(),
        }
    }

    /// 是否看起来已经有文件系统或分区表（用于"不自动接管已有布局"提示）。
    #[must_use]
    pub fn has_existing_layout(&self) -> bool {
        !self.partitions.is_empty()
            || self.partitions.iter().any(Partition::is_formatted)
            || self
                .stable_id
                .as_ref()
                .is_some_and(|id| id.kind() != StableIdKind::ById)
    }
}

/// 扫描所有整盘（分区挂在各自整盘下，并在顶层列表中跳过）。
pub fn discover_all(host: &dyn HostFs) -> Result<Vec<BlockDevice>> {
    let names = host.list(SYS_CLASS_BLOCK).map_err(|source| Error::Io {
        path: SYS_CLASS_BLOCK.to_owned(),
        source,
    })?;
    let context = DiscoveryContext::load(host);
    let mut devices = Vec::new();
    for name in names {
        if is_partition_entry(host, &name) {
            continue;
        }
        devices.push(build_device(host, &name, &context)?);
    }
    devices.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(devices)
}

/// 扫描单个整盘；名字不存在或是分区时返回 `None`。
pub fn discover(host: &dyn HostFs, name: &str) -> Result<Option<BlockDevice>> {
    if !host.exists(SYS_CLASS_BLOCK) || !host.exists(&format!("{SYS_CLASS_BLOCK}/{name}")) {
        return Ok(None);
    }
    if is_partition_entry(host, name) {
        return Ok(None);
    }
    let context = DiscoveryContext::load(host);
    build_device(host, name, &context).map(Some)
}

/// 把 `/dev/disk/by-id/<name>` 解析成内核名（不跟随到具体设备节点）。
#[must_use]
pub fn resolve_by_id(host: &dyn HostFs, link_name: &str) -> Option<String> {
    let target = host
        .read_link(&format!("{DEV_DISK_BY_ID}/{link_name}"))
        .ok()?;
    link_target_name(&target)
}

/// udev 反查索引：内核名 → 链接名列表。
type LinkIndex = BTreeMap<String, Vec<String>>;

/// by-id 反查表：整个设备的稳定标识（已排除 `-partN` 分区链接）。
pub fn by_id_links(host: &dyn HostFs) -> Result<LinkIndex> {
    Ok(by_id_index(host)?.0)
}

fn is_partition_entry(host: &dyn HostFs, name: &str) -> bool {
    host.exists(&format!("{SYS_CLASS_BLOCK}/{name}/partition"))
}

/// `/dev/disk/{by-id,by-partuuid,by-uuid}` 的反查索引。
///
/// by-id 分成两份：整盘链接与分区链接。分区链接以 `-partN` 结尾，
/// 不能把整盘的稳定标识算到分区头上（反之亦然）。
struct DiscoveryContext {
    by_id: LinkIndex,
    by_id_partitions: LinkIndex,
    by_partuuid: LinkIndex,
    by_uuid: LinkIndex,
}

impl DiscoveryContext {
    fn load(host: &dyn HostFs) -> Self {
        let (by_id, by_id_partitions) = by_id_index(host).unwrap_or_default();
        Self {
            by_id,
            by_id_partitions,
            by_partuuid: reverse_links(host, DEV_DISK_BY_PARTUUID),
            by_uuid: reverse_links(host, DEV_DISK_BY_UUID),
        }
    }

    /// 整盘首选标识：by-id > PARTUUID > UUID。
    fn stable_id_for(&self, name: &str) -> Option<StableDeviceId> {
        if let Some(id) = self.by_id_for(name) {
            return Some(id);
        }
        if let Some(partuuid) = first_link(&self.by_partuuid, name) {
            return Some(StableDeviceId::new(StableIdKind::PartUuid, partuuid));
        }
        first_link(&self.by_uuid, name).map(|uuid| StableDeviceId::new(StableIdKind::Uuid, uuid))
    }

    fn by_id_for(&self, name: &str) -> Option<StableDeviceId> {
        let links = self.by_id.get(name)?;
        pick_by_id_link(links).map(StableDeviceId::by_id)
    }

    fn partuuid_for(&self, name: &str) -> Option<String> {
        first_link(&self.by_partuuid, name)
    }

    fn uuid_for(&self, name: &str) -> Option<String> {
        first_link(&self.by_uuid, name)
    }
}

fn first_link(index: &LinkIndex, name: &str) -> Option<String> {
    index.get(name).and_then(|links| links.first()).cloned()
}

fn build_device(host: &dyn HostFs, name: &str, context: &DiscoveryContext) -> Result<BlockDevice> {
    let base = format!("{SYS_CLASS_BLOCK}/{name}");
    let size_sectors = read_u64(host, &format!("{base}/size")).unwrap_or(0);
    let kind = classify_kind(name);
    let link_target = host.read_link(&base).ok();
    let transport = detect_transport(
        name,
        link_target.as_deref(),
        context.by_id.get(name).map(Vec::as_slice),
    );
    let (slaves, holders) = read_relations(host, &base);

    let mut partitions = Vec::new();
    if let Ok(children) = host.list(&base) {
        for child in children {
            if child == name || !host.exists(&format!("{base}/{child}/partition")) {
                continue;
            }
            let part_base = format!("{base}/{child}");
            let number = read_u64(host, &format!("{part_base}/partition"))
                .and_then(|value| u32::try_from(value).ok())
                .unwrap_or(0);
            let size_sectors = read_u64(host, &format!("{part_base}/size")).unwrap_or(0);
            let (part_slaves, part_holders) = read_relations(host, &part_base);
            let read_only = read_bool(host, &format!("{part_base}/ro"))
                .or_else(|| read_bool(host, &format!("{base}/ro")))
                .unwrap_or(false);
            partitions.push(Partition {
                name: child.clone(),
                dev_path: PathBuf::from(format!("/dev/{child}")),
                number,
                size_bytes: partition::sectors_to_bytes(size_sectors),
                start_sector: read_u64(host, &format!("{part_base}/start")),
                read_only,
                rotational: read_bool(host, &format!("{part_base}/queue/rotational"))
                    .or_else(|| read_bool(host, &format!("{base}/queue/rotational")))
                    .or_else(|| read_bool(host, &format!("{base}/rota"))),
                transport: detect_transport(
                    &child,
                    link_target.as_deref(),
                    context.by_id_partitions.get(&child).map(Vec::as_slice),
                )
                .or(transport),
                holders: part_holders,
                slaves: part_slaves,
                by_id: context
                    .by_id_partitions
                    .get(&child)
                    .and_then(|links| pick_by_id_link(links))
                    .map(StableDeviceId::by_id),
                partuuid: context.partuuid_for(&child),
                uuid: context.uuid_for(&child),
            });
        }
    }
    partitions.sort_by_key(|partition| partition.number);

    Ok(BlockDevice {
        name: name.to_owned(),
        dev_path: PathBuf::from(format!("/dev/{name}")),
        kind,
        size_bytes: partition::sectors_to_bytes(size_sectors),
        removable: read_bool(host, &format!("{base}/removable")).unwrap_or(false),
        rotational: read_bool(host, &format!("{base}/queue/rotational"))
            .or_else(|| read_bool(host, &format!("{base}/rota"))),
        read_only: read_bool(host, &format!("{base}/ro")).unwrap_or(false),
        model: host.read_trimmed(&format!("{base}/device/model")),
        serial: host.read_trimmed(&format!("{base}/device/serial")),
        vendor: host.read_trimmed(&format!("{base}/device/vendor")),
        transport,
        holders,
        slaves,
        partitions,
        stable_id: context.stable_id_for(name),
    })
}

/// 读取 `slaves` / `holders` 目录（不存在时为空）。
fn read_relations(host: &dyn HostFs, base: &str) -> (Vec<String>, Vec<String>) {
    let mut slaves = host.list(&format!("{base}/slaves")).unwrap_or_default();
    slaves.sort();
    let mut holders = host.list(&format!("{base}/holders")).unwrap_or_default();
    holders.sort();
    (slaves, holders)
}

fn classify_kind(name: &str) -> DeviceKind {
    if name.starts_with("loop") {
        return DeviceKind::Loop;
    }
    if name.starts_with("sr") {
        return DeviceKind::Optical;
    }
    for prefix in ["dm-", "md", "zram", "ram", "nbd"] {
        if name.starts_with(prefix) {
            return DeviceKind::Virtual;
        }
    }
    DeviceKind::Disk
}

/// 传输类型推断：先看 sysfs 设备路径，再看 by-id 前缀，最后按内核命名兜底。
fn detect_transport(
    name: &str,
    link_target: Option<&Path>,
    by_id_links: Option<&[String]>,
) -> Option<Transport> {
    if let Some(target) = link_target {
        let target = target.to_string_lossy().to_ascii_lowercase();
        if target.contains("usb") {
            return Some(Transport::Usb);
        }
        if target.contains("virtio") {
            return Some(Transport::Virtio);
        }
        if target.contains("nvme") {
            return Some(Transport::Nvme);
        }
        if target.contains("mmc") {
            return Some(Transport::Mmc);
        }
        if target.contains("sata") || target.contains("ata") || target.contains("ahci") {
            return Some(Transport::Sata);
        }
        if target.contains("sas") || target.contains("scsi") {
            return Some(Transport::Scsi);
        }
    }
    if let Some(links) = by_id_links {
        for link in links {
            if link.starts_with("usb-") {
                return Some(Transport::Usb);
            }
            if link.starts_with("virtio-") {
                return Some(Transport::Virtio);
            }
            if link.starts_with("nvme-") {
                return Some(Transport::Nvme);
            }
            if link.starts_with("mmc-") {
                return Some(Transport::Mmc);
            }
            if link.starts_with("ata-") {
                return Some(Transport::Sata);
            }
            if link.starts_with("scsi-") {
                return Some(Transport::Scsi);
            }
        }
    }
    if name.starts_with("nvme") {
        return Some(Transport::Nvme);
    }
    if name.starts_with("mmcblk") {
        return Some(Transport::Mmc);
    }
    if name.starts_with("vd") {
        return Some(Transport::Virtio);
    }
    if name.starts_with("hd") {
        return Some(Transport::Sata);
    }
    // sd 既可能是 SATA 也可能是 SCSI/SAS，没有更多证据时不猜。
    None
}

/// by-id 链接的偏好：WWN / nvme-eui 最稳定，其余次之。
fn by_id_rank(link: &str) -> u8 {
    if link.starts_with("wwn-") || link.starts_with("nvme-eui.") {
        5
    } else if link.starts_with("ata-") || link.starts_with("nvme-") {
        4
    } else if link.starts_with("scsi-") {
        3
    } else if link.starts_with("usb-") || link.starts_with("virtio-") || link.starts_with("mmc-") {
        2
    } else {
        1
    }
}

/// 从候选链接中选最稳定的一条；同分时取字典序最小，保证结果可复现。
fn pick_by_id_link(links: &[String]) -> Option<String> {
    let mut best: Option<(u8, &String)> = None;
    for link in links {
        let rank = by_id_rank(link);
        match best {
            Some((best_rank, best_link))
                if rank < best_rank || (rank == best_rank && link >= best_link) => {}
            _ => best = Some((rank, link)),
        }
    }
    best.map(|(_, link)| link.clone())
}

/// 建立 by-id 反查索引，返回 `(整盘, 分区)`。
fn by_id_index(host: &dyn HostFs) -> Result<(LinkIndex, LinkIndex)> {
    let mut whole: LinkIndex = BTreeMap::new();
    let mut parts: LinkIndex = BTreeMap::new();
    let Ok(names) = host.list(DEV_DISK_BY_ID) else {
        return Ok((whole, parts));
    };
    for name in names {
        let Ok(target) = host.read_link(&format!("{DEV_DISK_BY_ID}/{name}")) else {
            continue;
        };
        let Some(kernel_name) = link_target_name(&target) else {
            continue;
        };
        let index = if name.contains("-part") {
            &mut parts
        } else {
            &mut whole
        };
        index.entry(kernel_name).or_default().push(name);
    }
    for index in [&mut whole, &mut parts] {
        for links in index.values_mut() {
            links.sort();
        }
    }
    Ok((whole, parts))
}

fn reverse_links(host: &dyn HostFs, directory: &str) -> LinkIndex {
    let mut index: LinkIndex = BTreeMap::new();
    let Ok(names) = host.list(directory) else {
        return index;
    };
    for name in names {
        let Ok(target) = host.read_link(&format!("{directory}/{name}")) else {
            continue;
        };
        if let Some(kernel_name) = link_target_name(&target) {
            index.entry(kernel_name).or_default().push(name);
        }
    }
    for links in index.values_mut() {
        links.sort();
    }
    index
}

fn link_target_name(target: &Path) -> Option<String> {
    target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
}

fn read_u64(host: &dyn HostFs, path: &str) -> Option<u64> {
    host.read_trimmed(path)?.parse::<u64>().ok()
}

fn read_bool(host: &dyn HostFs, path: &str) -> Option<bool> {
    match host.read_trimmed(path)?.as_str() {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::FixtureHost;

    fn fixture() -> FixtureHost {
        FixtureHost::new()
            // NVMe：型号/序列号齐全，带两个分区，by-id 与 by-uuid 都存在。
            .file("sys/class/block/nvme0n1/size", "2000000000\n")
            .file("sys/class/block/nvme0n1/removable", "0\n")
            .file("sys/class/block/nvme0n1/ro", "0\n")
            .file("sys/class/block/nvme0n1/queue/rotational", "0\n")
            .file("sys/class/block/nvme0n1/device/model", "Samsung SSD 980\n")
            .file("sys/class/block/nvme0n1/device/serial", "S64DNE0R\n")
            .file("sys/class/block/nvme0n1/device/vendor", "Samsung\n")
            .link("sys/class/block/nvme0n1", "../devices/pci0000:00/nvme/nvme0n1")
            .file("sys/class/block/nvme0n1/nvme0n1p1/partition", "1\n")
            .file("sys/class/block/nvme0n1/nvme0n1p1/size", "1048576\n")
            .file("sys/class/block/nvme0n1/nvme0n1p1/start", "2048\n")
            .file("sys/class/block/nvme0n1/nvme0n1p1/ro", "0\n")
            .file("sys/class/block/nvme0n1/nvme0n1p2/partition", "2\n")
            .file("sys/class/block/nvme0n1/nvme0n1p2/size", "1998951424\n")
            .file("sys/class/block/nvme0n1/nvme0n1p2/start", "1050624\n")
            .link("dev/disk/by-id/nvme-Samsung_SSD_980_S64DNE0R", "../../nvme0n1")
            .link("dev/disk/by-id/nvme-eui.0025384b71b0d1f4", "../../nvme0n1")
            .link("dev/disk/by-id/nvme-Samsung_SSD_980_S64DNE0R-part1", "../../nvme0n1p1")
            .link("dev/disk/by-partuuid/0123abcd-0001", "../../nvme0n1p1")
            .link("dev/disk/by-uuid/11111111-2222-3333-4444-555555555555", "../../nvme0n1p1")
            // SATA 移动盘：无 by-id，只有分区 PARTUUID。
            .file("sys/class/block/sda/size", "1000000000\n")
            .file("sys/class/block/sda/removable", "1\n")
            .file("sys/class/block/sda/queue/rotational", "1\n")
            .file("sys/class/block/sda/device/model", "USB Disk 3.0\n")
            .link(
                "sys/class/block/sda",
                "../devices/pci0000:00/0000:00:14.0/usb1/1-1/1-1:1.0/host6/target6:0:0/6:0:0:0/block/sda",
            )
            .file("sys/class/block/sda/sda1/partition", "1\n")
            .file("sys/class/block/sda/sda1/size", "999999488\n")
            .link("dev/disk/by-partuuid/abcd5678-0001", "../../sda1")
            // 虚拟设备（LVM），带 slaves / holders 关系。
            .file("sys/class/block/dm-0/size", "1000\n")
            .file("sys/class/block/dm-0/queue/rotational", "1\n")
            .link("sys/class/block/dm-0", "../devices/virtual/block/dm-0")
            .link("sys/class/block/dm-0/slaves/sdb2", "../../sdb2")
            // loop 设备。
            .file("sys/class/block/loop0/size", "100\n")
            // 整块设备直接放文件系统（无分区，只有 by-uuid）。
            .file("sys/class/block/sdc/size", "500000000\n")
            .link("dev/disk/by-uuid/99999999-2222-3333-4444-555555555555", "../../sdc")
            .link("dev/disk/by-id/ata-Another_Disk", "../../sdb")
            .file("sys/class/block/sdb/size", "500000000\n")
            .file("sys/class/block/sdb/ro", "0\n")
            .file("sys/class/block/sdb/rota", "0\n")
            .file("sys/class/block/sdb/sdb2/partition", "2\n")
            .file("sys/class/block/sdb/sdb2/size", "400000000\n")
            .link("sys/class/block/sdb/holders/dm-0", "../../dm-0")
    }

    #[test]
    fn enumerates_disks_with_partitions_and_attributes() {
        let devices = discover_all(&fixture()).expect("discover");
        let names: Vec<_> = devices.iter().map(|device| device.name.as_str()).collect();
        assert_eq!(names, vec!["dm-0", "loop0", "nvme0n1", "sda", "sdb", "sdc"]);

        let nvme = devices.iter().find(|d| d.name == "nvme0n1").expect("nvme");
        assert_eq!(nvme.kind, DeviceKind::Disk);
        assert_eq!(nvme.size_bytes, 1_024_000_000_000);
        assert!(!nvme.removable);
        assert!(!nvme.read_only);
        assert_eq!(nvme.rotational, Some(false));
        assert_eq!(nvme.model.as_deref(), Some("Samsung SSD 980"));
        assert_eq!(nvme.serial.as_deref(), Some("S64DNE0R"));
        assert_eq!(nvme.transport, Some(Transport::Nvme));
        assert_eq!(nvme.transport_label(), "nvme");
        assert_eq!(nvme.partitions.len(), 2);
        assert_eq!(nvme.partitions[0].name, "nvme0n1p1");
        assert_eq!(nvme.partitions[0].number, 1);
        assert_eq!(nvme.partitions[0].size_bytes, 512 * 1_048_576);
        assert_eq!(nvme.partitions[0].start_sector, Some(2048));
        assert_eq!(
            nvme.partitions[0].partuuid.as_deref(),
            Some("0123abcd-0001")
        );
        assert_eq!(
            nvme.partitions[0].uuid.as_deref(),
            Some("11111111-2222-3333-4444-555555555555")
        );
        assert_eq!(
            nvme.stable_id.as_ref().map(StableDeviceId::value),
            // nvme-eui（硬件 EUI）比型号+序列号组合更稳定，优先选用。
            Some("nvme-eui.0025384b71b0d1f4")
        );
        // 分区 by-id 优先于 PARTUUID。
        assert_eq!(
            nvme.partitions[0]
                .stable_id()
                .map(|id| id.value().to_owned()),
            Some("nvme-Samsung_SSD_980_S64DNE0R-part1".to_owned())
        );
    }

    #[test]
    fn partitions_parse_slaves_holders_and_read_only() {
        let devices = discover_all(&fixture()).expect("discover");
        let sdb = devices.iter().find(|d| d.name == "sdb").expect("sdb");
        assert_eq!(sdb.holders, vec!["dm-0".to_owned()]);
        assert!(sdb.slaves.is_empty());
        assert!(!sdb.read_only);
        assert_eq!(sdb.partitions[0].name, "sdb2");
        assert_eq!(sdb.partitions[0].number, 2);

        let dm = devices.iter().find(|d| d.name == "dm-0").expect("dm");
        assert_eq!(dm.slaves, vec!["sdb2".to_owned()]);
        assert!(dm.holders.is_empty());
        assert!(!dm.usable_for_pool());
    }

    #[test]
    fn usb_disk_transport_and_removable_are_detected() {
        let devices = discover_all(&fixture()).expect("discover");
        let sda = devices.iter().find(|d| d.name == "sda").expect("sda");
        assert_eq!(sda.transport, Some(Transport::Usb));
        assert!(sda.removable);
        assert_eq!(sda.rotational, Some(true));
        assert!(sda.stable_id.is_none());
        assert!(sda.has_unstable_name());
        // 整盘没有稳定标识：拒绝作为授权目标，而不是退回 /dev/sda。
        assert!(matches!(
            sda.authorization_target(),
            Err(Error::DeviceNotStable { .. })
        ));
        // 分区仍有 PARTUUID 作为次选稳定标识。
        let id = sda.partitions[0].stable_id().expect("partuuid");
        assert_eq!(id.kind(), StableIdKind::PartUuid);
        assert_eq!(id.as_path(), "/dev/disk/by-partuuid/abcd5678-0001");
    }

    #[test]
    fn whole_disk_falls_back_to_filesystem_uuid() {
        let devices = discover_all(&fixture()).expect("discover");
        let sdc = devices.iter().find(|d| d.name == "sdc").expect("sdc");
        let id = sdc.authorization_target().expect("uuid fallback");
        assert_eq!(id.kind(), StableIdKind::Uuid);
        assert_eq!(
            id.as_path(),
            "/dev/disk/by-uuid/99999999-2222-3333-4444-555555555555"
        );
        assert!(sdc.has_existing_layout());
    }

    #[test]
    fn by_id_is_preferred_over_other_links() {
        let devices = discover_all(&fixture()).expect("discover");
        let sdb = devices.iter().find(|d| d.name == "sdb").expect("sdb");
        let id = sdb.authorization_target().expect("by-id");
        assert_eq!(id.kind(), StableIdKind::ById);
        assert_eq!(id.value(), "ata-Another_Disk");
        assert_eq!(id.as_path(), "/dev/disk/by-id/ata-Another_Disk");
        // 没有 queue/rotational 时读老式 rota 属性。
        assert_eq!(sdb.rotational, Some(false));
    }

    #[test]
    fn virtual_and_loop_devices_are_not_pool_candidates() {
        let devices = discover_all(&fixture()).expect("discover");
        let dm = devices.iter().find(|d| d.name == "dm-0").expect("dm");
        assert_eq!(dm.kind, DeviceKind::Virtual);
        assert!(!dm.usable_for_pool());
        let loop0 = devices.iter().find(|d| d.name == "loop0").expect("loop");
        assert_eq!(loop0.kind, DeviceKind::Loop);
        assert!(!loop0.usable_for_pool());
        let nvme = devices.iter().find(|d| d.name == "nvme0n1").expect("nvme");
        assert!(nvme.usable_for_pool());
        assert!(nvme.has_existing_layout());
    }

    #[test]
    fn discover_single_device_and_reject_partitions() {
        let host = fixture();
        assert!(discover(&host, "nvme0n1").expect("discover").is_some());
        assert!(discover(&host, "nvme0n1p1").expect("discover").is_none());
        assert!(discover(&host, "sdz").expect("discover").is_none());
    }

    #[test]
    fn by_id_reverse_lookup_returns_kernel_name() {
        let host = fixture();
        assert_eq!(
            resolve_by_id(&host, "ata-Another_Disk").as_deref(),
            Some("sdb")
        );
        assert_eq!(resolve_by_id(&host, "nvme-eui.missing"), None);
        let index = by_id_links(&host).expect("index");
        assert_eq!(index.get("nvme0n1").map(Vec::len), Some(2));
        assert!(!index.contains_key("nvme0n1p1"));
    }

    #[test]
    fn read_only_disks_are_not_pool_candidates() {
        let host = FixtureHost::new()
            .file("sys/class/block/sdd/size", "1000\n")
            .file("sys/class/block/sdd/ro", "1\n")
            .file("sys/class/block/sdd/device/model", "Write Protected\n");
        let devices = discover_all(&host).expect("discover");
        assert_eq!(devices.len(), 1);
        assert!(devices[0].read_only);
        assert!(!devices[0].usable_for_pool());
    }

    #[test]
    fn transport_label_maps_none_to_unknown() {
        assert_eq!(transport_label(None), "unknown");
        assert_eq!(transport_label(Some(Transport::Sata)), "sata");
    }

    #[test]
    fn empty_sysfs_yields_no_devices() {
        let host = FixtureHost::new();
        assert!(discover_all(&host).is_err());
        assert_eq!(by_id_links(&host).expect("index").len(), 0);
    }
}
