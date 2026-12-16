//! 存储池模型与设备对账（§4.2 / §4.4 / §2.2）。
//!
//! 关键约定：
//! - `PoolId` 是 ovoNAS 内部标识，`fs_uuid` 是底层文件系统的稳定 UUID，两者分离；
//! - 名称与挂载路径分离：改名不影响其他服务，改挂载路径要显式操作；
//! - 成员一律使用稳定标识（by-id / PARTUUID / UUID），**不允许** `/dev/sdX`；
//! - 设备消失只标记 `Degraded` / `Missing`，**绝不自动改写成员列表**；
//!   UUID 重现也只是"提示确认"，不自动接管（§4.5 / §21.3）。
//!
//! 对账函数是纯函数：返回新的状态与原因，由 Core 决定是否持久化。

use std::collections::BTreeSet;
use std::path::PathBuf;

use chrono::{DateTime, Utc};

pub mod plan;

pub use ovonas_common::ids::PoolId;
pub use plan::{
    CreatePoolPlan, DestroyPoolPlan, ImportPoolPlan, MountPlan, PartitionPlan, ScrubPlan,
    UnmountPlan, WipePlan,
};

use crate::device::{StableDeviceId, StableIdKind};
use crate::error::{Error, Result};
use crate::filesystem::{BtrfsProfiles, FilesystemKind};

/// 存储池状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoolStatus {
    /// 成员齐全且已挂载。
    Online,
    /// 成员缺失或元数据异常，但仍有数据可访问。
    Degraded,
    /// 全部成员都不在，无法访问。
    Missing,
    /// 成员齐全但未挂载。
    Unmounted,
}

impl PoolStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::Degraded => "degraded",
            Self::Missing => "missing",
            Self::Unmounted => "unmounted",
        }
    }

    #[must_use]
    pub fn is_healthy(self) -> bool {
        matches!(self, Self::Online | Self::Unmounted)
    }

    /// 是否需要提醒用户（UI 显示警告色）。
    #[must_use]
    pub fn needs_attention(self) -> bool {
        matches!(self, Self::Degraded | Self::Missing)
    }
}

impl std::fmt::Display for PoolStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 存储池来源。导入的池与新建的池在 UI 上必须可区分（§2.2 显式导入）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoolOrigin {
    /// ovoNAS 创建。
    Created,
    /// 用户显式导入的已有文件系统。
    Imported,
}

impl PoolOrigin {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Imported => "imported",
        }
    }
}

/// 存储池记录。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Pool {
    pub id: PoolId,
    /// 用户自定义显示名，可修改，不参与底层标识。
    pub name: String,
    /// 底层文件系统 UUID（稳定标识）。
    pub fs_uuid: String,
    /// 挂载路径，与名称分离。
    pub mount_path: PathBuf,
    pub filesystem: FilesystemKind,
    /// 成员设备的稳定标识；顺序有意义（Btrfs 按添加顺序展示）。
    pub members: Vec<StableDeviceId>,
    /// 仅 Btrfs 有；Data / Metadata 分开保存。
    pub profiles: Option<BtrfsProfiles>,
    pub status: PoolStatus,
    pub origin: PoolOrigin,
    pub created_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
}

impl Pool {
    /// 创建一条新记录（尚未落库、未验证）。
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        fs_uuid: impl Into<String>,
        mount_path: impl Into<PathBuf>,
        filesystem: FilesystemKind,
        members: Vec<StableDeviceId>,
    ) -> Self {
        let profiles = if filesystem == FilesystemKind::Btrfs {
            Some(BtrfsProfiles::single())
        } else {
            None
        };
        Self {
            id: PoolId::new(),
            name: name.into(),
            fs_uuid: fs_uuid.into(),
            mount_path: mount_path.into(),
            filesystem,
            members,
            profiles,
            status: PoolStatus::Unmounted,
            origin: PoolOrigin::Created,
            created_at: Some(Utc::now()),
            updated_at: Some(Utc::now()),
        }
    }

    /// 显式导入已有文件系统。
    #[must_use]
    pub fn imported(
        name: impl Into<String>,
        fs_uuid: impl Into<String>,
        mount_path: impl Into<PathBuf>,
        filesystem: FilesystemKind,
        members: Vec<StableDeviceId>,
        profiles: Option<BtrfsProfiles>,
    ) -> Self {
        let mut pool = Self::new(name, fs_uuid, mount_path, filesystem, members);
        pool.profiles = profiles;
        pool.origin = PoolOrigin::Imported;
        pool
    }

    /// 校验记录完整性。不访问设备。
    pub fn validate(&self) -> Result<()> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err(Error::InvalidPool("存储池名称不能为空".to_owned()));
        }
        if name.chars().count() > 64 {
            return Err(Error::InvalidPool(
                "存储池名称不能超过 64 个字符".to_owned(),
            ));
        }
        if name.chars().any(char::is_control) {
            return Err(Error::InvalidPool("存储池名称不能包含控制字符".to_owned()));
        }
        if !self.mount_path.is_absolute() {
            return Err(Error::InvalidPool(format!(
                "挂载路径必须是绝对路径：{}",
                self.mount_path.display()
            )));
        }
        if self.fs_uuid.trim().is_empty() || self.fs_uuid.chars().any(char::is_whitespace) {
            return Err(Error::InvalidPool("文件系统 UUID 不合法".to_owned()));
        }
        uuid::Uuid::parse_str(self.fs_uuid.trim()).map_err(|_| {
            Error::InvalidPool(format!("文件系统 UUID 不是合法 UUID：{}", self.fs_uuid))
        })?;

        if self.members.is_empty() {
            return Err(Error::InvalidPool("存储池至少需要 1 个成员设备".to_owned()));
        }
        let mut seen = BTreeSet::new();
        for member in &self.members {
            let value = member.value();
            if value.trim().is_empty()
                || value.contains('/')
                || value.chars().any(char::is_whitespace)
            {
                return Err(Error::InvalidPool(format!("成员标识不合法：{value}")));
            }
            if member.kind() == StableIdKind::ById && value.starts_with("/dev/") {
                return Err(Error::InvalidPool(format!(
                    "成员必须使用稳定标识，不能是内核名：{value}"
                )));
            }
            if !seen.insert(member.clone()) {
                return Err(Error::InvalidPool(format!("成员重复：{member}")));
            }
        }

        match self.filesystem {
            FilesystemKind::Ext4 => {
                if self.members.len() != 1 {
                    return Err(Error::InvalidPool(format!(
                        "ext4 只支持单设备存储池，收到 {} 个成员",
                        self.members.len()
                    )));
                }
                if self.profiles.is_some() {
                    return Err(Error::InvalidPool(
                        "ext4 存储池不能有 Btrfs profile".to_owned(),
                    ));
                }
            }
            FilesystemKind::Btrfs => {
                let profiles = self.profiles.ok_or_else(|| {
                    Error::InvalidPool("Btrfs 存储池必须记录 Data/Metadata profile".to_owned())
                })?;
                profiles.validate(self.members.len())?;
            }
        }
        Ok(())
    }

    /// 成员数量。
    #[must_use]
    pub fn member_count(&self) -> usize {
        self.members.len()
    }

    /// 成员在 `/dev/disk/{by-id,by-partuuid,by-uuid}` 下的路径（用于展示与审计）。
    #[must_use]
    pub fn member_paths(&self) -> Vec<String> {
        self.members.iter().map(StableDeviceId::as_path).collect()
    }

    /// 显式记录新状态；**只更新状态**，不触碰成员列表。
    ///
    /// 对账结果必须经用户或调度器显式落库，避免"设备一插拔成员就变了"。
    pub fn record_status(&mut self, status: PoolStatus) {
        if self.status != status {
            self.status = status;
            self.updated_at = Some(Utc::now());
        }
    }
}

/// 对账所需的观测事实（由设备发现 + mountinfo 汇总而来）。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PoolObservation {
    /// 当前在场的成员（稳定标识集合）。
    pub present_members: BTreeSet<StableDeviceId>,
    pub mounted: bool,
    pub read_only: bool,
    /// 实际挂载点上的文件系统 UUID（读不到时为 `None`）。
    pub mounted_fs_uuid: Option<String>,
    /// 实际挂载点。
    pub mounted_at: Option<PathBuf>,
    /// 记录中的 UUID 是否出现在**非成员**设备上（UUID 重现，只提示不接管）。
    pub detached_uuid_present: bool,
}

/// 对账发现的问题；每条都要展示给用户。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "issue", rename_all = "snake_case")]
pub enum PoolIssue {
    /// 部分成员缺失。
    MissingMembers { count: usize },
    /// 全部成员缺失。
    AllMembersMissing,
    /// 成员齐全但未挂载。
    NotMounted,
    /// 挂载点上的 UUID 与记录不一致（可能挂错了设备）。
    UuidMismatch {
        expected: String,
        actual: Option<String>,
    },
    /// 实际挂载点与记录的挂载路径不一致。
    MountPathMismatch { expected: String, actual: String },
    /// UUID 在其他设备上重现；需要用户确认是否恢复，不自动接管。
    DetachedUuidSeen,
}

impl std::fmt::Display for PoolIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingMembers { count } => write!(f, "{count} 个成员设备不在场"),
            Self::AllMembersMissing => f.write_str("所有成员设备都不在场"),
            Self::NotMounted => f.write_str("成员齐全但未挂载"),
            Self::UuidMismatch { expected, actual } => match actual {
                Some(actual) => write!(
                    f,
                    "挂载点文件系统 UUID 不一致：期望 {expected}，实际 {actual}"
                ),
                None => write!(f, "无法读取挂载点文件系统 UUID（期望 {expected}）"),
            },
            Self::MountPathMismatch { expected, actual } => {
                write!(f, "实际挂载点 {actual} 与记录 {expected} 不一致")
            }
            Self::DetachedUuidSeen => f.write_str("该 UUID 在其他设备上重现，需要用户确认"),
        }
    }
}

/// 对账结果。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PoolReconciliation {
    pub status: PoolStatus,
    pub missing_members: Vec<StableDeviceId>,
    pub issues: Vec<PoolIssue>,
    /// 需要用户确认后才能改变记录（UUID 重现、挂载点不符）。
    pub requires_confirmation: bool,
    pub read_only: bool,
}

impl PoolReconciliation {
    /// 是否有需要展示的告警。
    #[must_use]
    pub fn has_issues(&self) -> bool {
        !self.issues.is_empty()
    }
}

/// 用观测事实对账；**不修改**传入的池记录，也不改变成员列表。
#[must_use]
pub fn reconcile(pool: &Pool, observed: &PoolObservation) -> PoolReconciliation {
    let missing_members: Vec<StableDeviceId> = pool
        .members
        .iter()
        .filter(|member| !observed.present_members.contains(*member))
        .cloned()
        .collect();

    let mut issues = Vec::new();
    let mut requires_confirmation = false;

    let status = if missing_members.len() == pool.members.len() && !pool.members.is_empty() {
        issues.push(PoolIssue::AllMembersMissing);
        PoolStatus::Missing
    } else if !missing_members.is_empty() {
        issues.push(PoolIssue::MissingMembers {
            count: missing_members.len(),
        });
        PoolStatus::Degraded
    } else if !observed.mounted {
        issues.push(PoolIssue::NotMounted);
        PoolStatus::Unmounted
    } else if observed
        .mounted_fs_uuid
        .as_deref()
        .is_some_and(|uuid| uuid != pool.fs_uuid)
    {
        issues.push(PoolIssue::UuidMismatch {
            expected: pool.fs_uuid.clone(),
            actual: observed.mounted_fs_uuid.clone(),
        });
        requires_confirmation = true;
        PoolStatus::Degraded
    } else {
        PoolStatus::Online
    };

    if let Some(actual) = &observed.mounted_at {
        if actual != &pool.mount_path {
            issues.push(PoolIssue::MountPathMismatch {
                expected: pool.mount_path.display().to_string(),
                actual: actual.display().to_string(),
            });
            requires_confirmation = true;
        }
    }

    if observed.detached_uuid_present {
        issues.push(PoolIssue::DetachedUuidSeen);
        requires_confirmation = true;
    }

    PoolReconciliation {
        status,
        missing_members,
        issues,
        requires_confirmation,
        read_only: observed.read_only,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(name: &str) -> StableDeviceId {
        StableDeviceId::by_id(format!("ata-{name}"))
    }

    fn btrfs_pool() -> Pool {
        let mut pool = Pool::new(
            "media",
            "11111111-2222-3333-4444-555555555555",
            "/mnt/media",
            FilesystemKind::Btrfs,
            vec![id("a"), id("b")],
        );
        pool.profiles = Some(BtrfsProfiles::new(
            crate::filesystem::BtrfsProfile::Raid1,
            crate::filesystem::BtrfsProfile::Raid1,
        ));
        pool
    }

    fn all_present(pool: &Pool) -> PoolObservation {
        PoolObservation {
            present_members: pool.members.iter().cloned().collect(),
            mounted: true,
            read_only: false,
            mounted_fs_uuid: Some(pool.fs_uuid.clone()),
            mounted_at: Some(pool.mount_path.clone()),
            detached_uuid_present: false,
        }
    }

    #[test]
    fn valid_pools_pass_validation() {
        btrfs_pool().validate().expect("btrfs pool");
        let ext4 = Pool::new(
            "data",
            "11111111-2222-3333-4444-555555555555",
            "/mnt/data",
            FilesystemKind::Ext4,
            vec![id("single")],
        );
        ext4.validate().expect("ext4 pool");
    }

    #[test]
    fn ext4_rejects_multiple_members() {
        let pool = Pool::new(
            "data",
            "11111111-2222-3333-4444-555555555555",
            "/mnt/data",
            FilesystemKind::Ext4,
            vec![id("a"), id("b")],
        );
        assert!(pool.validate().is_err());
    }

    #[test]
    fn btrfs_requires_profiles_and_enough_devices() {
        let mut pool = btrfs_pool();
        pool.members.truncate(1);
        assert!(pool.validate().is_err());
        pool.members.push(id("b"));
        pool.profiles = None;
        assert!(pool.validate().is_err());
    }

    #[test]
    fn invalid_fields_are_rejected() {
        let mut pool = btrfs_pool();
        pool.name = "  ".to_owned();
        assert!(pool.validate().is_err());

        let mut pool = btrfs_pool();
        pool.mount_path = PathBuf::from("relative/path");
        assert!(pool.validate().is_err());

        let mut pool = btrfs_pool();
        pool.fs_uuid = "not-a-uuid".to_owned();
        assert!(pool.validate().is_err());

        let mut pool = btrfs_pool();
        pool.members = vec![id("a"), id("a")];
        assert!(pool.validate().is_err());

        let mut pool = btrfs_pool();
        pool.members = vec![StableDeviceId::new(StableIdKind::ById, "/dev/sda")];
        assert!(pool.validate().is_err());
    }

    #[test]
    fn all_present_and_mounted_is_online() {
        let pool = btrfs_pool();
        let reconciliation = reconcile(&pool, &all_present(&pool));
        assert_eq!(reconciliation.status, PoolStatus::Online);
        assert!(!reconciliation.has_issues());
        assert!(!reconciliation.requires_confirmation);
        assert!(!reconciliation.read_only);
    }

    #[test]
    fn missing_member_degrades_without_rewriting_members() {
        let pool = btrfs_pool();
        let before = pool.clone();
        let mut observation = all_present(&pool);
        observation.present_members.remove(&id("b"));
        let reconciliation = reconcile(&pool, &observation);
        assert_eq!(reconciliation.status, PoolStatus::Degraded);
        assert_eq!(reconciliation.missing_members, vec![id("b")]);
        assert!(reconciliation.has_issues());
        // 对账是纯函数：成员列表原封不动。
        assert_eq!(pool, before);
        assert_eq!(pool.members.len(), 2);
    }

    #[test]
    fn all_members_missing_is_missing() {
        let pool = btrfs_pool();
        let observation = PoolObservation {
            present_members: BTreeSet::new(),
            mounted: false,
            ..PoolObservation::default()
        };
        let reconciliation = reconcile(&pool, &observation);
        assert_eq!(reconciliation.status, PoolStatus::Missing);
        assert_eq!(reconciliation.missing_members.len(), 2);
        assert!(
            reconciliation
                .issues
                .contains(&PoolIssue::AllMembersMissing)
        );
    }

    #[test]
    fn complete_but_unmounted_is_unmounted() {
        let pool = btrfs_pool();
        let mut observation = all_present(&pool);
        observation.mounted = false;
        observation.mounted_fs_uuid = None;
        observation.mounted_at = None;
        let reconciliation = reconcile(&pool, &observation);
        assert_eq!(reconciliation.status, PoolStatus::Unmounted);
        assert!(reconciliation.issues.contains(&PoolIssue::NotMounted));
    }

    #[test]
    fn uuid_mismatch_requires_confirmation() {
        let pool = btrfs_pool();
        let mut observation = all_present(&pool);
        observation.mounted_fs_uuid = Some("99999999-2222-3333-4444-555555555555".to_owned());
        let reconciliation = reconcile(&pool, &observation);
        assert_eq!(reconciliation.status, PoolStatus::Degraded);
        assert!(reconciliation.requires_confirmation);
        assert!(
            reconciliation
                .issues
                .iter()
                .any(|issue| matches!(issue, PoolIssue::UuidMismatch { .. }))
        );
    }

    #[test]
    fn detached_uuid_only_asks_for_confirmation() {
        let pool = btrfs_pool();
        let mut observation = all_present(&pool);
        observation.detached_uuid_present = true;
        observation.mounted = false;
        let reconciliation = reconcile(&pool, &observation);
        // 状态仍是 Unmounted，但需要用户确认是否恢复；成员不自动改动。
        assert_eq!(reconciliation.status, PoolStatus::Unmounted);
        assert!(reconciliation.requires_confirmation);
        assert!(reconciliation.issues.contains(&PoolIssue::DetachedUuidSeen));
    }

    #[test]
    fn read_only_mount_is_reported() {
        let pool = btrfs_pool();
        let mut observation = all_present(&pool);
        observation.read_only = true;
        assert!(reconcile(&pool, &observation).read_only);
    }

    #[test]
    fn record_status_only_changes_status() {
        let mut pool = btrfs_pool();
        let members = pool.members.clone();
        pool.record_status(PoolStatus::Degraded);
        assert_eq!(pool.status, PoolStatus::Degraded);
        assert_eq!(pool.members, members);
        assert!(pool.updated_at.is_some());
    }

    #[test]
    fn pool_round_trips_through_json() {
        let pool = btrfs_pool();
        let json = serde_json::to_string(&pool).expect("serialize");
        let back: Pool = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(pool, back);
        assert_eq!(back.member_paths()[0], "/dev/disk/by-id/ata-a");
    }
}
