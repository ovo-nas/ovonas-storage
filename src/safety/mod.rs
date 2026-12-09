//! 系统盘三级保护判定（§4.6 / §21.3 / ADR-0013）。
//!
//! 判定来源：
//! - `/proc/self/mountinfo`：根、`/boot`、`/efi`、`/boot/efi` 所在块设备；
//! - `/proc/cmdline` 的 `root=` 与 `rootfstype=`；
//! - `/etc/fstab` 中的 `/`、`/boot`、`/efi`、`/boot/efi` 与 swap 条目；
//! - `/proc/swaps` 的 swap 设备；
//! - 设备映射依赖链：`/sys/class/block/<dev>/slaves`（LVM PV / LUKS 底层 / DM 上游）
//!   与 `holders`（叠在系统设备之上的 DM/MD 设备）。
//!
//! 等级规则：
//! - **PrimarySystem（硬锁）**：直接承载根/boot/efi/swap 的设备；承载系统数据链的整盘；
//!   以及**无法判定**的情况（来源不可读、设备身份无法解析、设备不在 sysfs 中）；
//! - **MayContainSystemData（软锁）**：同盘的其他分区、处于系统设备依赖链上的
//!   PV/LUKS 底层/父设备、叠在系统设备之上的 holders；可人工解锁，且仅对当前操作有效；
//! - **Normal**：其余设备。
//!
//! **本模块只做判定，不做授权。** Root Helper 必须独立重新扫描并判定，不能沿用 Core
//! 的结论；"已解锁"状态只对当前操作有效（§4.6 / §21.3）。

use std::collections::{BTreeSet, VecDeque};
use std::path::Path;

use crate::device::partition;
use crate::error::Result;
use crate::filesystem::validate_device_argument;
use crate::host::HostFs;
use crate::mount::{self, FstabEntry};

const SYS_CLASS_BLOCK: &str = "sys/class/block";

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
    /// LVM / LUKS / DM 依赖链（上游或下游）。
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

/// 整机的"系统足迹"。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SystemFootprint {
    /// 直接承载系统挂载的块设备（根/boot/efi/swap 的 source）。
    pub system_devices: BTreeSet<String>,
    /// 系统设备的依赖链：上游 `slaves`（PV/LUKS 底层）与下游 `holders`。
    pub dependent_devices: BTreeSet<String>,
    /// 承载系统设备或依赖链的整盘。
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
        self.system_devices.contains(kernel_name) || self.primary_disks.contains(kernel_name)
    }

    /// 目标设备是否处于系统设备的依赖链上。
    #[must_use]
    pub fn is_dependent_device(&self, kernel_name: &str) -> bool {
        self.dependent_devices.contains(kernel_name)
    }
}

/// 判定结果（带结构化原因）。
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

/// 面向 Core / CLI 的简化判定结果：等级 + 可展示的中文原因。
///
/// 这只是**判定**，不是授权；Helper 收到操作请求时必须重新调用本 crate 独立判定。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SafetyAssessment {
    pub level: SafetyLevel,
    pub reasons: Vec<String>,
}

impl SafetyAssessment {
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.level.is_locked()
    }

    #[must_use]
    pub fn requires_manual_unlock(&self) -> bool {
        self.level.can_manual_unlock()
    }

    #[must_use]
    pub fn summary(&self) -> String {
        if self.reasons.is_empty() {
            return self.level.to_string();
        }
        format!("{}：{}", self.level, self.reasons.join("；"))
    }
}

// 保持与旧调用方兼容：fstab 解析统一放在 [`crate::mount`]。
pub use crate::mount::{parse_fstab, read_fstab};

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
                record_direct(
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
        Ok(cmdline) => {
            match cmdline_root(&cmdline) {
                Some(root) => record_direct(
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
            }
            if let Some(rootfstype) = cmdline_rootfstype(&cmdline) {
                footprint.evidence.push(ProtectionReason::new(
                    ReasonCode::KernelCmdline,
                    format!("内核 rootfstype={rootfstype}"),
                ));
            }
        }
        Err(error) => {
            footprint.conclusive = false;
            footprint.evidence.push(ProtectionReason::new(
                ReasonCode::SourceUnavailable,
                format!("无法读取 /proc/cmdline：{error}"),
            ));
        }
    }

    match mount::read_fstab(host) {
        Ok(entries) => {
            for entry in &entries {
                if !is_system_fstab_entry(entry) {
                    continue;
                }
                record_direct(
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
                record_direct(host, &mut footprint, &device, ReasonCode::Swap, "swap 设备");
            }
        }
        Err(_) => footprint.evidence.push(ProtectionReason::new(
            ReasonCode::SourceUnavailable,
            "/proc/swaps 不可读，swap 设备未纳入判定",
        )),
    }

    if footprint.system_devices.is_empty() {
        footprint.conclusive = false;
        footprint.evidence.push(ProtectionReason::new(
            ReasonCode::Undetermined,
            "未能识别任何系统设备，按默认锁定处理",
        ));
    }

    footprint
}

/// 判定目标设备的保护等级（结构化结果）。
///
/// `target` 必须是 `/dev/...` 路径（by-id / mapper / 内核名均可），
/// 不允许相对路径或注入字符。**本函数只判定，不授权。**
pub fn classify(host: &dyn HostFs, target: &str) -> Result<ProtectionReport> {
    validate_device_argument(target)?;
    let footprint = system_footprint(host);
    let Some(kernel_name) = normalize_device_name(host, target) else {
        return Ok(protected_report(
            // 连设备身份都无法确认：默认硬锁，不允许通过 ovoNAS 操作。
            SafetyLevel::PrimarySystem,
            vec![ProtectionReason::new(
                ReasonCode::UnknownDevice,
                format!("无法把 {target} 解析为块设备，按默认锁定处理"),
            )],
            false,
        ));
    };
    let disk = disk_of(host, &kernel_name);
    let partition = is_partition_device(host, &kernel_name);
    let mut reasons = related_evidence(&footprint, &kernel_name, &disk);

    let level = if footprint.system_devices.contains(&kernel_name) {
        reasons.push(ProtectionReason::new(
            ReasonCode::SystemDevice,
            format!("{kernel_name} 直接承载系统数据（{target}）"),
        ));
        SafetyLevel::PrimarySystem
    } else if !partition && footprint.primary_disks.contains(&kernel_name) {
        reasons.push(ProtectionReason::new(
            ReasonCode::SystemDevice,
            format!("{kernel_name} 是承载系统数据链的整盘"),
        ));
        SafetyLevel::PrimarySystem
    } else if footprint.dependent_devices.contains(&kernel_name) {
        reasons.push(ProtectionReason::new(
            ReasonCode::UpstreamChain,
            format!(
                "{kernel_name} 处于系统设备的依赖链上（PV/LUKS/DM 上游或 holders），\
                 可能包含系统数据"
            ),
        ));
        SafetyLevel::MayContainSystemData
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
    } else if !host.exists(&format!("{SYS_CLASS_BLOCK}/{kernel_name}")) {
        reasons.push(ProtectionReason::new(
            ReasonCode::UnknownDevice,
            format!("{kernel_name} 不在 sysfs 中，无法确认用途"),
        ));
        return Ok(protected_report(SafetyLevel::PrimarySystem, reasons, false));
    } else {
        SafetyLevel::Normal
    };

    Ok(protected_report(level, reasons, footprint.conclusive))
}

/// 简化判定：等级 + 中文原因字符串，直接给 UI / CLI 用。
pub fn assess(host: &dyn HostFs, target: &str) -> Result<SafetyAssessment> {
    let report = classify(host, target)?;
    Ok(SafetyAssessment {
        level: report.level,
        reasons: report
            .reasons
            .into_iter()
            .map(|reason| reason.detail)
            .collect(),
    })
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
    if let Ok(target) = host.read_link(&format!("{SYS_CLASS_BLOCK}/{kernel_name}")) {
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
        if host.exists(&format!("{SYS_CLASS_BLOCK}/{parent}"))
            || host.exists(&format!("{SYS_CLASS_BLOCK}/{kernel_name}/partition"))
        {
            return parent;
        }
    }
    kernel_name.to_owned()
}

/// 是否是分区（sysfs 属性优先，命名推断兜底）。
#[must_use]
pub fn is_partition_device(host: &dyn HostFs, kernel_name: &str) -> bool {
    host.exists(&format!("{SYS_CLASS_BLOCK}/{kernel_name}/partition"))
        || partition::partition_parent(kernel_name).is_some()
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

/// `/proc/cmdline` 中的 `rootfstype=` 值。
#[must_use]
pub fn cmdline_rootfstype(cmdline: &str) -> Option<String> {
    cmdline
        .split_whitespace()
        .find_map(|token| token.strip_prefix("rootfstype="))
        .map(str::to_owned)
        .filter(|value| !value.is_empty())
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

/// 记录一个直接承载系统数据的设备，并展开其依赖链。
fn record_direct(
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
    footprint.system_devices.insert(kernel_name.clone());
    footprint.evidence.push(ProtectionReason::new(
        code,
        format!("{context}：{raw} → {kernel_name}"),
    ));
    expand_chain(host, footprint, &kernel_name, context);
}

/// 沿 `slaves`（上游：PV / LUKS 底层）与 `holders`（下游：DM/MD）
/// 双向展开依赖链，并记录整盘。
fn expand_chain(host: &dyn HostFs, footprint: &mut SystemFootprint, root: &str, context: &str) {
    let mut queue = VecDeque::from([root.to_owned()]);
    let mut visited = BTreeSet::new();
    while let Some(name) = queue.pop_front() {
        if !visited.insert(name.clone()) {
            continue;
        }
        if name != root {
            footprint.dependent_devices.insert(name.clone());
        }
        let disk = disk_of(host, &name);
        if disk != name {
            // 分区：记录父整盘。
            footprint.primary_disks.insert(disk);
        } else if !is_virtual_device_name(&name) {
            // 物理整盘本身。
            footprint.primary_disks.insert(name.clone());
        }
        // 虚拟设备（dm-/md/loop...）不是"整盘"，不写入 primary_disks，
        // 否则 holders 展开出的 dm-5 会被误判成整盘而被硬锁。

        for (relation, label) in [("slaves", "上游"), ("holders", "下游")] {
            let Ok(names) = host.list(&format!("{SYS_CLASS_BLOCK}/{name}/{relation}")) else {
                continue;
            };
            for relative in names {
                footprint.evidence.push(ProtectionReason::new(
                    ReasonCode::UpstreamChain,
                    format!("{name} 的{label}设备 {relative}（LVM/LUKS/DM 链，来自{context}）"),
                ));
                queue.push_back(relative);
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

/// 虚拟块设备的命名（无物理整盘含义）。
fn is_virtual_device_name(name: &str) -> bool {
    ["dm-", "md", "loop", "zram", "ram", "nbd"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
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
                "BOOT_IMAGE=/vmlinuz-linux root=/dev/nvme0n1p2 rootfstype=ext4 ro quiet\n",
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
            .link(
                "sys/class/block/nvme0n1p1",
                "../devices/pci0000:00/block/nvme0n1/nvme0n1p1",
            )
            .link(
                "sys/class/block/nvme0n1p4",
                "../devices/pci0000:00/block/nvme0n1/nvme0n1p4",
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
            .file(
                "proc/cmdline",
                "root=/dev/mapper/vg-root rootfstype=ext4 ro\n",
            )
            .file(
                "proc/swaps",
                "Filename Type Size Used Priority\n/dev/dm-1 partition 8388604 0 -2\n",
            )
            .link("dev/mapper/vg-root", "../dm-0")
            .link("dev/mapper/vg-swap", "../dm-1")
            .link("sys/class/block/dm-0", "../devices/virtual/block/dm-0")
            .link("sys/class/block/dm-1", "../devices/virtual/block/dm-1")
            // dm-0 的上游是 PV 分区 nvme0n1p3。
            .link("sys/class/block/dm-0/slaves/nvme0n1p3", "../../nvme0n1p3")
            .link("sys/class/block/dm-1/slaves/nvme0n1p4", "../../nvme0n1p4")
            // 反过来，PV 分区持有 dm-0。
            .link("sys/class/block/nvme0n1p3/holders/dm-0", "../../dm-0")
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
            .link(
                "sys/class/block/nvme0n1p5",
                "../devices/pci0000:00/block/nvme0n1/nvme0n1p5",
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
        assert!(footprint.system_devices.contains("nvme0n1p2"));
        assert!(footprint.system_devices.contains("nvme0n1p1"));
        assert!(footprint.system_devices.contains("nvme0n1p4"));
        // fstab 中的 /boot/efi 条目指向另一块盘。
        assert!(footprint.system_devices.contains("sdd1"));
        assert!(footprint.primary_disks.contains("nvme0n1"));
        assert!(footprint.primary_disks.contains("sdd"));
        // /mnt/extra 不是系统挂载点。
        assert!(!footprint.system_devices.contains("sdc1"));
        // swapfile 不是块设备。
        assert!(!footprint.system_devices.contains("swapfile"));
        assert!(footprint.evidence.iter().any(|reason| {
            reason.code == ReasonCode::KernelCmdline && reason.detail.contains("rootfstype=ext4")
        }));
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
    fn lvm_chain_marks_pv_disk_and_holders_correctly() {
        let host = lvm_host();
        let footprint = system_footprint(&host);
        assert!(footprint.system_devices.contains("dm-0"));
        assert!(footprint.system_devices.contains("nvme0n1p1"));
        // 上游 PV 与 swap 的底层分区属于依赖链，不是直接系统设备。
        assert!(footprint.dependent_devices.contains("nvme0n1p3"));
        assert!(footprint.dependent_devices.contains("nvme0n1p4"));
        assert!(footprint.primary_disks.contains("nvme0n1"));

        // 根 dm 设备本身：PrimarySystem。
        let root = classify(&host, "/dev/mapper/vg-root").expect("classify");
        assert_eq!(root.level, SafetyLevel::PrimarySystem);

        // 底层 PV 分区：MayContainSystemData（§21.3：依赖的 PV）。
        let pv = classify(&host, "/dev/nvme0n1p3").expect("classify");
        assert_eq!(pv.level, SafetyLevel::MayContainSystemData);
        assert!(pv.requires_manual_unlock());
        assert!(
            pv.reasons
                .iter()
                .any(|reason| reason.code == ReasonCode::UpstreamChain)
        );

        // 同盘的启动分区直接承载系统数据：PrimarySystem。
        let boot = classify(&host, "/dev/nvme0n1p1").expect("classify");
        assert_eq!(boot.level, SafetyLevel::PrimarySystem);

        // 同盘其他分区：MayContainSystemData。
        let sibling = classify(&host, "/dev/nvme0n1p5").expect("classify");
        assert_eq!(sibling.level, SafetyLevel::MayContainSystemData);

        // 整盘 nvme0n1 承载系统链：PrimarySystem。
        let disk = classify(&host, "/dev/nvme0n1").expect("classify");
        assert_eq!(disk.level, SafetyLevel::PrimarySystem);

        let other = classify(&host, "/dev/sda1").expect("classify");
        assert_eq!(other.level, SafetyLevel::Normal);
    }

    #[test]
    fn holders_of_system_device_are_soft_locked() {
        // 根直接在一个整盘 sdb 上，sdb 之上又叠了一个 dm-5（例如 LUKS 容器）。
        let host = FixtureHost::new()
            .file(
                "proc/self/mountinfo",
                "30 20 8:16 / / rw,relatime shared:1 - ext4 /dev/sdb rw\n",
            )
            .file("proc/cmdline", "root=/dev/sdb ro\n")
            .link("sys/class/block/sdb", "../devices/pci0000:00/block/sdb")
            .link("sys/class/block/sdb/holders/dm-5", "../../dm-5")
            .link("sys/class/block/dm-5", "../devices/virtual/block/dm-5")
            .file("sys/class/block/sdb/size", "1000\n")
            .file("sys/class/block/dm-5/size", "1000\n")
            .file("sys/class/block/sda/size", "1000\n");
        let footprint = system_footprint(&host);
        assert!(footprint.system_devices.contains("sdb"));
        assert!(footprint.dependent_devices.contains("dm-5"));
        let holder = classify(&host, "/dev/dm-5").expect("classify");
        assert_eq!(holder.level, SafetyLevel::MayContainSystemData);
        assert!(
            holder
                .reasons
                .iter()
                .any(|reason| reason.code == ReasonCode::UpstreamChain)
        );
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
    fn unknown_device_defaults_to_hard_lock() {
        let host = simple_host();
        let report = classify(&host, "/dev/sdz").expect("classify");
        // 无法判定用途 → 默认硬锁。
        assert_eq!(report.level, SafetyLevel::PrimarySystem);
        assert!(!report.conclusive);
        assert!(!report.requires_manual_unlock());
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
        assert!(footprint.system_devices.is_empty());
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
    fn safety_assessment_carries_string_reasons() {
        let host = simple_host();
        let assessment = assess(&host, "/dev/nvme0n1").expect("assess");
        assert_eq!(assessment.level, SafetyLevel::PrimarySystem);
        assert!(assessment.is_locked());
        assert!(!assessment.requires_manual_unlock());
        assert!(
            assessment
                .reasons
                .iter()
                .any(|reason| reason.contains("系统"))
        );
        assert!(assessment.summary().contains("primary_system"));

        let data = assess(&host, "/dev/sdb1").expect("assess");
        assert_eq!(data.level, SafetyLevel::Normal);
        assert!(!data.is_locked());
    }

    #[test]
    fn cmdline_root_and_rootfstype_are_parsed() {
        assert_eq!(
            cmdline_root("ro root=UUID=abcd quiet").as_deref(),
            Some("UUID=abcd")
        );
        assert_eq!(
            cmdline_root("ro root=/dev/nvme0n1p2").as_deref(),
            Some("/dev/nvme0n1p2")
        );
        assert_eq!(cmdline_root("ro quiet"), None);
        assert_eq!(
            cmdline_rootfstype("root=/dev/sda1 rootfstype=btrfs ro").as_deref(),
            Some("btrfs")
        );
        assert_eq!(cmdline_rootfstype("root=/dev/sda1 ro"), None);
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
            is_read_only: false,
            fs_uuid: None,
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
