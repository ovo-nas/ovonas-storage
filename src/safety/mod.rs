//! 系统盘三级保护判定（§4.6 / §2.3 / §21.3）。
//!
//! 判定来源：
//! - `/proc/self/mountinfo`：根、`/boot`、`/efi`、`/boot/efi` 所在块设备；
//! - 设备映射上游链：`/sys/class/block/<dev>/slaves`（LVM / LUKS / DM，尽力而为）；
//! - `/proc/cmdline` 的 `root=`（支持 `UUID=` / `PARTUUID=` / `LABEL=`）；
//! - `/etc/fstab` 中与系统挂载点相关的条目；
//! - `/proc/swaps` 的 swap 设备。
//!
//! 等级规则：
//! - 设备本身承载根/boot/efi/swap，或是这些设备的底层 PV → `PrimarySystem`；
//! - 承载系统数据的整盘（含"根分区的父设备"）→ `PrimarySystem`；
//! - 与系统设备同盘的其他分区 → `MayContainSystemData`；
//! - 其余 → `Normal`；
//! - **无法判定默认锁定**：无法识别根设备时整机判定为 `PrimarySystem`；
//!   单个目标设备无法确认身份时按 `MayContainSystemData`（可人工解锁）处理。
//!
//! **本模块只做判定，不做授权。** Root Helper 必须独立重新判定，不能沿用 Core 的
//! 结论；"已解锁"状态只对当前操作有效（§4.6 / §21.3）。

use std::collections::{BTreeSet, VecDeque};
use std::path::Path;

use crate::device::partition;
use crate::error::Result;
use crate::filesystem::validate_device_argument;
use crate::host::HostFs;
use crate::mount;

/// 三级保护等级。
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SafetyLevel {
    /// 普通数据盘：正常运行。
    Normal,
    /// 可能包含系统数据：自动锁定，展示原因，用户可手动解锁且仅对当前操作有效。
    MayContainSystemData,
    /// 主系统磁盘：完全保护，不提供软件解锁入口，只允许只读查看。
    PrimarySystem,
}

impl SafetyLevel {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::MayContainSystemData => "may_contain_system_data",
            Self::PrimarySystem => "primary_system",
        }
    }

    /// 是否锁定（非 `Normal` 即锁定）。
    #[must_use]
    pub fn is_locked(self) -> bool {
        !matches!(self, Self::Normal)
    }

    /// 是否允许人工解锁（只有"可能包含系统数据"允许）。
    #[must_use]
    pub fn can_manual_unlock(self) -> bool {
        matches!(self, Self::MayContainSystemData)
    }

    /// 是否完全保护（无软件解锁入口）。
    #[must_use]
    pub fn is_hard_locked(self) -> bool {
        matches!(self, Self::PrimarySystem)
    }
}

impl std::fmt::Display for SafetyLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 判定依据的类型，便于 UI 分类展示与测试断言。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonCode {
    Root,
    Boot,
    Efi,
    Swap,
    KernelCmdline,
    Fstab,
    /// 与系统设备同盘。
    SameDisk,
    /// LVM / LUKS / DM 上游链。
    UpstreamChain,
    /// 设备本身承载系统数据。
    SystemDevice,
    /// 无法解析或找到该设备。
    UnknownDevice,
    /// 无法判定用途（默认锁定）。
    Undetermined,
    /// 判定来源不可读。
    SourceUnavailable,
}

impl ReasonCode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Boot => "boot",
            Self::Efi => "efi",
            Self::Swap => "swap",
            Self::KernelCmdline => "kernel_cmdline",
            Self::Fstab => "fstab",
            Self::SameDisk => "same_disk",
            Self::UpstreamChain => "upstream_chain",
            Self::SystemDevice => "system_device",
            Self::UnknownDevice => "unknown_device",
            Self::Undetermined => "undetermined",
            Self::SourceUnavailable => "source_unavailable",
        }
    }
}

/// 一条判定依据。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProtectionReason {
    pub code: ReasonCode,
    /// 面向用户的说明（中文）。
    pub detail: String,
}

impl ProtectionReason {
    #[must_use]
    pub fn new(code: ReasonCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for ProtectionReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

/// 整机的"系统足迹"：哪些设备/整盘承载系统数据。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SystemFootprint {
    /// 内核名集合：根/boot/efi/swap 设备及其上游链。
    pub primary_devices: BTreeSet<String>,
    /// 承载系统数据的整盘（含虚拟设备本身）。
    pub primary_disks: BTreeSet<String>,
    /// 判定依据（同时用于展示"锁定原因"）。
    pub evidence: Vec<ProtectionReason>,
    /// 是否足以得出结论；`false` 时调用方必须默认锁定。
    pub conclusive: bool,
}

impl SystemFootprint {
    /// 目标设备是否直接承载系统数据。
    #[must_use]
    pub fn is_system_device(&self, kernel_name: &str) -> bool {
        self.primary_devices.contains(kernel_name) || self.primary_disks.contains(kernel_name)
    }
}

/// 判定结果。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProtectionReport {
    pub level: SafetyLevel,
    pub reasons: Vec<ProtectionReason>,
    /// 判定是否完整；`false` 表示依据不全，已按默认锁定处理。
    pub conclusive: bool,
}

impl ProtectionReport {
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.level.is_locked()
    }

    #[must_use]
    pub fn requires_manual_unlock(&self) -> bool {
        self.level.can_manual_unlock()
    }

    #[must_use]
    pub fn is_hard_locked(&self) -> bool {
        self.level.is_hard_locked()
    }

    /// 一行结论 + 原因，用于确认页。
    #[must_use]
    pub fn summary(&self) -> String {
        let level = match self.level {
            SafetyLevel::Normal => "普通数据盘",
            SafetyLevel::MayContainSystemData => "可能包含系统数据（已锁定，可人工解锁）",
            SafetyLevel::PrimarySystem => "主系统磁盘（完全保护）",
        };
        if self.reasons.is_empty() {
            return level.to_owned();
        }
        let reasons: Vec<&str> = self
            .reasons
            .iter()
            .map(|reason| reason.detail.as_str())
            .collect();
        format!("{level}：{}", reasons.join("；"))
    }
}

/// 收集整机系统足迹；永不返回错误，读不到的来源会记录为证据并降低可信度。
#[must_use]
pub fn system_footprint(host: &dyn HostFs) -> SystemFootprint {
    let mut footprint = SystemFootprint {
        conclusive: true,
        ..SystemFootprint::default()
    };
    let mut saw_root = false;

    match mount::read_mountinfo(host) {
        Ok(entries) => {
            for entry in &entries {
                let (code, context) = match entry.mount_point.as_str() {
                    "/" => (ReasonCode::Root, "根文件系统"),
                    "/boot" => (ReasonCode::Boot, "启动分区"),
                    "/efi" | "/boot/efi" => (ReasonCode::Efi, "EFI 分区"),
                    _ => continue,
                };
                if !entry.is_block_device() {
                    continue;
                }
                if code == ReasonCode::Root {
                    saw_root = true;
                }
                record_source(
                    host,
                    &mut footprint,
                    &entry.source,
                    code,
                    &format!("{context}挂载于 {}", entry.mount_point),
                );
            }
            if !saw_root {
                footprint.conclusive = false;
                footprint.evidence.push(ProtectionReason::new(
                    ReasonCode::Undetermined,
                    "mountinfo 中没有块设备类型的根挂载，无法确认系统盘",
                ));
            }
        }
        Err(error) => {
            footprint.conclusive = false;
            footprint.evidence.push(ProtectionReason::new(
                ReasonCode::SourceUnavailable,
                format!("无法读取 /proc/self/mountinfo：{error}"),
            ));
        }
    }

    match host.read("proc/cmdline") {
        Ok(cmdline) => match cmdline_root(&cmdline) {
            Some(root) => record_source(
                host,
                &mut footprint,
                &root,
                ReasonCode::KernelCmdline,
                "内核 root= 参数",
            ),
            None => footprint.evidence.push(ProtectionReason::new(
                ReasonCode::KernelCmdline,
                "内核 cmdline 未提供 root= 参数",
            )),
        },
        Err(error) => {
            footprint.conclusive = false;
            footprint.evidence.push(ProtectionReason::new(
                ReasonCode::SourceUnavailable,
                format!("无法读取 /proc/cmdline：{error}"),
            ));
        }
    }

    match host.read("etc/fstab") {
        Ok(text) => {
            for entry in parse_fstab(&text) {
                if !is_system_fstab_entry(&entry) {
                    continue;
                }
                record_source(
                    host,
                    &mut footprint,
                    &entry.source,
                    ReasonCode::Fstab,
                    &format!("fstab 条目 {}（{}）", entry.mount_point, entry.fs_type),
                );
            }
        }
        Err(_) => footprint.evidence.push(ProtectionReason::new(
            ReasonCode::SourceUnavailable,
            "/etc/fstab 不可读（可能不存在），仅依赖运行时数据判定",
        )),
    }

    match host.read("proc/swaps") {
        Ok(text) => {
            for device in parse_swap_devices(&text) {
                record_source(host, &mut footprint, &device, ReasonCode::Swap, "swap 设备");
            }
        }
        Err(_) => footprint.evidence.push(ProtectionReason::new(
            ReasonCode::SourceUnavailable,
            "/proc/swaps 不可读，swap 设备未纳入判定",
        )),
    }

    if footprint.primary_devices.is_empty() {
        footprint.conclusive = false;
        footprint.evidence.push(ProtectionReason::new(
            ReasonCode::Undetermined,
            "未能识别任何系统设备，按默认锁定处理",
        ));
    }

    footprint
}

/// 判定目标设备的保护等级。
///
/// `target` 必须是 `/dev/...` 路径（by-id / mapper / 内核名均可），
/// 不允许相对路径或注入字符。
pub fn classify(host: &dyn HostFs, target: &str) -> Result<ProtectionReport> {
    validate_device_argument(target)?;
    let footprint = system_footprint(host);
    let Some(kernel_name) = normalize_device_name(host, target) else {
        return Ok(protected_report(
            if footprint.conclusive {
                SafetyLevel::MayContainSystemData
            } else {
                SafetyLevel::PrimarySystem
            },
            vec![ProtectionReason::new(
                ReasonCode::UnknownDevice,
                format!("无法把 {target} 解析为块设备，按默认锁定处理"),
            )],
            false,
        ));
    };
    let disk = disk_of(host, &kernel_name);

    let mut reasons: Vec<ProtectionReason> = related_evidence(&footprint, &kernel_name, &disk);

    let level = if footprint.primary_devices.contains(&kernel_name) {
        reasons.push(ProtectionReason::new(
            ReasonCode::SystemDevice,
            format!("{kernel_name} 直接承载系统数据（{}）", target),
        ));
        SafetyLevel::PrimarySystem
    } else if footprint.primary_disks.contains(&kernel_name) {
        reasons.push(ProtectionReason::new(
            ReasonCode::SystemDevice,
            format!("{kernel_name} 是承载系统数据的整盘"),
        ));
        SafetyLevel::PrimarySystem
    } else if footprint.primary_disks.contains(&disk) {
        reasons.push(ProtectionReason::new(
            ReasonCode::SameDisk,
            format!("{kernel_name} 与系统盘 {disk} 同盘，可能包含系统数据"),
        ));
        SafetyLevel::MayContainSystemData
    } else if !footprint.conclusive {
        reasons.push(ProtectionReason::new(
            ReasonCode::Undetermined,
            "系统盘判定不完整，按默认锁定处理",
        ));
        SafetyLevel::PrimarySystem
    } else if !host.exists(&format!("sys/class/block/{kernel_name}")) {
        reasons.push(ProtectionReason::new(
            ReasonCode::UnknownDevice,
            format!("{kernel_name} 不在 sysfs 中，无法确认用途"),
        ));
        return Ok(protected_report(
            SafetyLevel::MayContainSystemData,
            reasons,
            false,
        ));
    } else {
        SafetyLevel::Normal
    };

    Ok(protected_report(level, reasons, footprint.conclusive))
}

fn protected_report(
    level: SafetyLevel,
    reasons: Vec<ProtectionReason>,
    conclusive: bool,
) -> ProtectionReport {
    ProtectionReport {
        level,
        reasons,
        conclusive,
    }
}

fn related_evidence(
    footprint: &SystemFootprint,
    kernel_name: &str,
    disk: &str,
) -> Vec<ProtectionReason> {
    footprint
        .evidence
        .iter()
        .filter(|reason| reason.detail.contains(kernel_name) || reason.detail.contains(disk))
        .cloned()
        .collect()
}

/// 把路径/`UUID=` 等形式归一化成内核名（`sda1` / `dm-0` / `nvme0n1p2`）。
#[must_use]
pub fn normalize_device_name(host: &dyn HostFs, value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    for (prefix, directory) in [
        ("UUID=", "dev/disk/by-uuid"),
        ("PARTUUID=", "dev/disk/by-partuuid"),
        ("LABEL=", "dev/disk/by-label"),
    ] {
        if let Some(rest) = value.strip_prefix(prefix) {
            let target = host
                .read_link(&format!("{directory}/{}", rest.trim()))
                .ok()?;
            return link_target_name(&target);
        }
    }
    if let Ok(target) = host.read_link(value) {
        if let Some(name) = link_target_name(&target) {
            return Some(name);
        }
    }
    if value.starts_with("/dev/mapper/") || value.starts_with("/dev/disk/") {
        // 符号链接解析失败时不猜名字，交由调用方按"无法判定"处理。
        return None;
    }
    let rest = value.strip_prefix("/dev/")?;
    if rest.is_empty() || rest.contains('/') {
        return None;
    }
    Some(rest.to_owned())
}

/// 整盘名：分区返回父设备，虚拟设备与整盘返回自身。
#[must_use]
pub fn disk_of(host: &dyn HostFs, kernel_name: &str) -> String {
    if let Ok(target) = host.read_link(&format!("sys/class/block/{kernel_name}")) {
        if let Some(parent) = target
            .parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
        {
            if !parent.is_empty() && parent != "block" {
                return parent.to_owned();
            }
        }
    }
    if let Some(parent) = partition::partition_parent(kernel_name) {
        // 分区条目可能尚未出现在 class/block（例如设备刚插入），按命名推断，
        // 仅当父整盘在 sysfs 中可见时才采信。
        if host.exists(&format!("sys/class/block/{parent}"))
            || host.exists(&format!("sys/class/block/{kernel_name}/partition"))
        {
            return parent;
        }
    }
    kernel_name.to_owned()
}

/// `/proc/cmdline` 中的 `root=` 值（保持原样，可能是 UUID= / 设备路径）。
#[must_use]
pub fn cmdline_root(cmdline: &str) -> Option<String> {
    cmdline
        .split_whitespace()
        .find_map(|token| token.strip_prefix("root="))
        .map(str::to_owned)
        .filter(|value| !value.is_empty())
}

/// fstab 条目（只保留判定需要的字段）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FstabEntry {
    pub source: String,
    pub mount_point: String,
    pub fs_type: String,
    pub options: Vec<String>,
}

/// 解析 fstab：跳过空行与注释，字段不足 4 个的行忽略。
#[must_use]
pub fn parse_fstab(text: &str) -> Vec<FstabEntry> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        entries.push(FstabEntry {
            source: fields[0].to_owned(),
            mount_point: fields[1].to_owned(),
            fs_type: fields[2].to_owned(),
            options: fields[3].split(',').map(str::to_owned).collect(),
        });
    }
    entries
}

fn is_system_fstab_entry(entry: &FstabEntry) -> bool {
    if entry.fs_type == "swap" {
        return true;
    }
    matches!(
        entry.mount_point.as_str(),
        "/" | "/boot" | "/efi" | "/boot/efi"
    )
}

/// `/proc/swaps` 中的块设备（忽略 swapfile）。
#[must_use]
pub fn parse_swap_devices(text: &str) -> Vec<String> {
    text.lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().next())
        .filter(|device| device.starts_with("/dev/"))
        .map(str::to_owned)
        .collect()
}

/// 把系统设备及其上游链记入足迹。
fn record_source(
    host: &dyn HostFs,
    footprint: &mut SystemFootprint,
    raw: &str,
    code: ReasonCode,
    context: &str,
) {
    let Some(kernel_name) = normalize_device_name(host, raw) else {
        footprint.evidence.push(ProtectionReason::new(
            ReasonCode::UnknownDevice,
            format!("无法解析 {raw}（{context}）对应的块设备"),
        ));
        return;
    };
    footprint.evidence.push(ProtectionReason::new(
        code,
        format!("{context}：{raw} → {kernel_name}"),
    ));
    expand_upstream(host, footprint, &kernel_name, context);
}

/// 沿 `slaves` 向上游展开（LVM PV / LUKS 底层设备 / DM 链），并记录整盘。
fn expand_upstream(
    host: &dyn HostFs,
    footprint: &mut SystemFootprint,
    kernel_name: &str,
    context: &str,
) {
    let mut queue = VecDeque::from([kernel_name.to_owned()]);
    let mut visited = BTreeSet::new();
    while let Some(name) = queue.pop_front() {
        if !visited.insert(name.clone()) {
            continue;
        }
        footprint.primary_devices.insert(name.clone());
        footprint.primary_disks.insert(disk_of(host, &name));

        if let Ok(slaves) = host.list(&format!("sys/class/block/{name}/slaves")) {
            for slave in slaves {
                footprint.evidence.push(ProtectionReason::new(
                    ReasonCode::UpstreamChain,
                    format!("{name} 的上游设备 {slave}（LVM/LUKS/DM 链，来自{context}）"),
                ));
                queue.push_back(slave);
            }
        }
    }
}

fn link_target_name(target: &Path) -> Option<String> {
    target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::FixtureHost;

    fn simple_host() -> FixtureHost {
        FixtureHost::new()
            .file(
                "proc/self/mountinfo",
                "\
30 20 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
31 30 259:3 / /boot rw,relatime shared:2 - ext4 /dev/nvme0n1p1 rw
32 30 259:4 / /efi rw,relatime shared:3 - vfat /dev/nvme0n1p1 rw,fmask=0077
33 30 259:5 / /mnt/data rw,relatime shared:4 - btrfs /dev/sdb1 rw
",
            )
            .file(
                "proc/cmdline",
                "BOOT_IMAGE=/vmlinuz-linux root=/dev/nvme0n1p2 ro quiet\n",
            )
            .file(
                "proc/swaps",
                "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n\
                 /dev/nvme0n1p4                          partition\t8388604\t\t0\t\t-2\n\
                 /swapfile                               file\t\t4194300\t\t0\t\t-3\n",
            )
            .file(
                "etc/fstab",
                "\
# /etc/fstab
UUID=11111111-2222-3333-4444-555555555555 /               ext4 defaults 0 1
/dev/sdd1                                 /boot/efi       vfat umask=0077 0 2
/dev/sdc1                                 /mnt/extra      ext4 defaults 0 2
",
            )
            .link(
                "dev/disk/by-uuid/11111111-2222-3333-4444-555555555555",
                "../../nvme0n1p2",
            )
            // 整盘与分区（真实 sysfs 中 class/block 同时有整盘与分区链接）。
            .link(
                "sys/class/block/nvme0n1",
                "../devices/pci0000:00/block/nvme0n1",
            )
            .link(
                "sys/class/block/nvme0n1p2",
                "../devices/pci0000:00/block/nvme0n1/nvme0n1p2",
            )
            .link("sys/class/block/sdb", "../devices/pci0000:00/block/sdb")
            .link(
                "sys/class/block/sdb1",
                "../devices/pci0000:00/block/sdb/sdb1",
            )
            .link("sys/class/block/sdc", "../devices/pci0000:00/block/sdc")
            .link(
                "sys/class/block/sdc1",
                "../devices/pci0000:00/block/sdc/sdc1",
            )
            .link("sys/class/block/sdd", "../devices/pci0000:00/block/sdd")
            .link(
                "sys/class/block/sdd1",
                "../devices/pci0000:00/block/sdd/sdd1",
            )
            .file("sys/class/block/nvme0n1/size", "2000000000\n")
            .file("sys/class/block/sdb/size", "1000000000\n")
            .file("sys/class/block/sdc/size", "1000000000\n")
            .file("sys/class/block/sdd/size", "1000000000\n")
    }

    fn lvm_host() -> FixtureHost {
        FixtureHost::new()
            .file(
                "proc/self/mountinfo",
                "\
30 20 253:0 / / rw,relatime shared:1 - ext4 /dev/mapper/vg-root rw
31 30 253:1 / /boot rw,relatime shared:2 - ext4 /dev/nvme0n1p1 rw
",
            )
            .file("proc/cmdline", "root=/dev/mapper/vg-root ro\n")
            .file(
                "proc/swaps",
                "Filename Type Size Used Priority\n/dev/dm-1 partition 8388604 0 -2\n",
            )
            .link("dev/mapper/vg-root", "../dm-0")
            .link("dev/mapper/vg-swap", "../dm-1")
            .link("sys/class/block/dm-0", "../devices/virtual/block/dm-0")
            .link("sys/class/block/dm-1", "../devices/virtual/block/dm-1")
            .link("sys/class/block/dm-0/slaves/nvme0n1p3", "../../nvme0n1p3")
            .link("sys/class/block/dm-1/slaves/nvme0n1p4", "../../nvme0n1p4")
            .link(
                "sys/class/block/nvme0n1",
                "../devices/pci0000:00/block/nvme0n1",
            )
            .link(
                "sys/class/block/nvme0n1p1",
                "../devices/pci0000:00/block/nvme0n1/nvme0n1p1",
            )
            .link(
                "sys/class/block/nvme0n1p3",
                "../devices/pci0000:00/block/nvme0n1/nvme0n1p3",
            )
            .link(
                "sys/class/block/nvme0n1p4",
                "../devices/pci0000:00/block/nvme0n1/nvme0n1p4",
            )
            .link("sys/class/block/sda", "../devices/pci0000:00/block/sda")
            .link(
                "sys/class/block/sda1",
                "../devices/pci0000:00/block/sda/sda1",
            )
            .file("sys/class/block/nvme0n1/size", "2000000000\n")
    }

    #[test]
    fn footprint_marks_root_boot_efi_and_swap() {
        let footprint = system_footprint(&simple_host());
        assert!(footprint.conclusive);
        assert!(footprint.primary_devices.contains("nvme0n1p2"));
        assert!(footprint.primary_devices.contains("nvme0n1p1"));
        assert!(footprint.primary_devices.contains("nvme0n1p4"));
        // fstab 中的 /boot/efi 条目指向另一块盘。
        assert!(footprint.primary_devices.contains("sdd1"));
        assert!(footprint.primary_disks.contains("nvme0n1"));
        assert!(footprint.primary_disks.contains("sdd"));
        // /mnt/extra 不是系统挂载点。
        assert!(!footprint.primary_devices.contains("sdc1"));
        // swapfile 不是块设备。
        assert!(!footprint.primary_devices.contains("swapfile"));
    }

    #[test]
    fn root_disk_and_boot_partition_are_primary() {
        let host = simple_host();
        let root_disk = classify(&host, "/dev/nvme0n1").expect("classify");
        assert_eq!(root_disk.level, SafetyLevel::PrimarySystem);
        assert!(root_disk.is_hard_locked());
        assert!(!root_disk.requires_manual_unlock());

        let boot = classify(&host, "/dev/nvme0n1p1").expect("classify");
        assert_eq!(boot.level, SafetyLevel::PrimarySystem);

        let root = classify(&host, "/dev/nvme0n1p2").expect("classify");
        assert_eq!(root.level, SafetyLevel::PrimarySystem);
        assert!(root.summary().contains("主系统磁盘"));
    }

    #[test]
    fn other_partition_on_system_disk_is_soft_locked() {
        let host = simple_host();
        let report = classify(&host, "/dev/nvme0n1p5").expect("classify");
        assert_eq!(report.level, SafetyLevel::MayContainSystemData);
        assert!(report.requires_manual_unlock());
        assert!(!report.is_hard_locked());
        assert!(report.summary().contains("同盘"));
    }

    #[test]
    fn data_disks_are_normal() {
        let host = simple_host();
        for device in ["/dev/sdb1", "/dev/sdb", "/dev/sdc1"] {
            let report = classify(&host, device).expect("classify");
            assert_eq!(report.level, SafetyLevel::Normal, "{device}");
            assert!(!report.is_locked());
        }
    }

    #[test]
    fn fstab_is_an_independent_evidence_source() {
        let host = simple_host();
        let report = classify(&host, "/dev/sdd1").expect("classify");
        assert_eq!(report.level, SafetyLevel::PrimarySystem);
        assert!(
            report
                .reasons
                .iter()
                .any(|reason| reason.code == ReasonCode::Fstab)
        );
    }

    #[test]
    fn lvm_chain_marks_pv_and_disk_as_primary() {
        let host = lvm_host();
        let footprint = system_footprint(&host);
        assert!(footprint.primary_devices.contains("dm-0"));
        assert!(footprint.primary_devices.contains("nvme0n1p3"));
        assert!(footprint.primary_devices.contains("dm-1"));
        assert!(footprint.primary_devices.contains("nvme0n1p4"));
        assert!(footprint.primary_disks.contains("nvme0n1"));

        let pv = classify(&host, "/dev/nvme0n1p3").expect("classify");
        assert_eq!(pv.level, SafetyLevel::PrimarySystem);
        assert!(
            pv.reasons
                .iter()
                .any(|reason| reason.code == ReasonCode::UpstreamChain)
        );

        let sibling = classify(&host, "/dev/nvme0n1p1").expect("classify");
        assert_eq!(sibling.level, SafetyLevel::PrimarySystem);

        let other = classify(&host, "/dev/sda1").expect("classify");
        assert_eq!(other.level, SafetyLevel::Normal);
    }

    #[test]
    fn mapper_path_is_normalised() {
        let host = lvm_host();
        assert_eq!(
            normalize_device_name(&host, "/dev/mapper/vg-root").as_deref(),
            Some("dm-0")
        );
        assert_eq!(
            normalize_device_name(&host, "/dev/dm-0").as_deref(),
            Some("dm-0")
        );
        assert_eq!(
            normalize_device_name(&host, "UUID=11111111-2222-3333-4444-666666666666"),
            None
        );
    }

    #[test]
    fn unknown_device_is_locked_without_conclusion() {
        let host = simple_host();
        let report = classify(&host, "/dev/sdz").expect("classify");
        assert_eq!(report.level, SafetyLevel::MayContainSystemData);
        assert!(!report.conclusive);
        assert!(
            report
                .reasons
                .iter()
                .any(|r| r.code == ReasonCode::UnknownDevice)
        );
    }

    #[test]
    fn unreadable_sources_default_to_hard_lock() {
        let host = FixtureHost::new();
        let footprint = system_footprint(&host);
        assert!(!footprint.conclusive);
        assert!(footprint.primary_devices.is_empty());
        let report = classify(&host, "/dev/sda1").expect("classify");
        assert_eq!(report.level, SafetyLevel::PrimarySystem);
        assert!(!report.conclusive);
    }

    #[test]
    fn invalid_targets_are_rejected_before_judgement() {
        let host = simple_host();
        assert!(classify(&host, "sda1").is_err());
        assert!(classify(&host, "/dev/../etc/passwd").is_err());
        assert!(classify(&host, "").is_err());
    }

    #[test]
    fn cmdline_root_supports_uuid_and_plain_paths() {
        assert_eq!(
            cmdline_root("ro root=UUID=abcd qui").as_deref(),
            Some("UUID=abcd")
        );
        assert_eq!(
            cmdline_root("ro root=/dev/nvme0n1p2").as_deref(),
            Some("/dev/nvme0n1p2")
        );
        assert_eq!(cmdline_root("ro quiet"), None);
    }

    #[test]
    fn fstab_parsing_skips_comments_and_short_lines() {
        let entries = parse_fstab("# comment\n\n/dev/sda1 / ext4 defaults 0 1\nbroken line\n");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].mount_point, "/");
        assert!(is_system_fstab_entry(&entries[0]));
        let swap = FstabEntry {
            source: "/dev/sdb1".to_owned(),
            mount_point: "none".to_owned(),
            fs_type: "swap".to_owned(),
            options: Vec::new(),
        };
        assert!(is_system_fstab_entry(&swap));
    }

    #[test]
    fn footprint_serialises_for_api() {
        let footprint = system_footprint(&simple_host());
        let json = serde_json::to_string(&footprint).expect("serialize");
        assert!(json.contains("nvme0n1p2"));
    }
}
