//! 存储操作计划（命令构造 + 稳定 JSON 摘要）。
//!
//! 每个计划都是**纯数据**：
//! - `steps`：按顺序执行的外部命令（只构造，不执行）；
//! - `plan_json`：规范化后的计划快照，供
//!   [`ovonas_common::rpc::operation_digest`] 计算一次性授权摘要。
//!
//! `plan_json` 的键顺序与结构体字段声明顺序无关：所有对象递归按键名排序，
//! 数组保持语义顺序。因此 Core 与 Helper 各自构造同一份计划时摘要必然一致。
//!
//! 三个动作必须分离（§4.5 / ADR-0013）：
//! - [`UnmountPlan`]：只卸载；
//! - [`DestroyPoolPlan`]：卸载 + 擦除文件系统签名（销毁底层数据）；
//! - 删除 ovoNAS 管理记录不在这里，也不会产生任何命令。

use std::collections::BTreeSet;
use std::path::PathBuf;

use ovonas_common::rpc::{OperationKind, operation_digest};
use serde_json::{Map, Value, json};

use crate::device::StableDeviceId;
use crate::error::{Error, Result};
use crate::filesystem::wipe::{WipeLevel, wipe_steps};
use crate::filesystem::{
    BtrfsProfile, BtrfsProfiles, CommandSpec, FilesystemKind, MkfsPlan, probe,
    validate_mount_argument,
};
use crate::mount::{mount_command, umount_command};
use crate::pool::{Pool, PoolId};

/// 新建存储池的完整计划。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CreatePoolPlan {
    pub name: String,
    /// 目标文件系统（ext4 / btrfs）。
    pub fs: FilesystemKind,
    /// 成员设备的稳定标识（禁止 `/dev/sdX`）。
    pub devices: Vec<StableDeviceId>,
    pub mount_path: PathBuf,
    /// 仅 Btrfs 使用；ext4 必须为 `None`。
    pub data_profile: Option<BtrfsProfile>,
    pub metadata_profile: Option<BtrfsProfile>,
    pub steps: Vec<CommandSpec>,
    pub plan_json: Value,
}

impl CreatePoolPlan {
    /// 构造计划并做静态校验（不访问任何设备）。
    pub fn new(
        name: impl Into<String>,
        fs: FilesystemKind,
        devices: Vec<StableDeviceId>,
        mount_path: impl Into<PathBuf>,
        profiles: Option<BtrfsProfiles>,
    ) -> Result<Self> {
        let name = name.into().trim().to_owned();
        validate_plan_name(&name)?;
        let mount_path = mount_path.into();
        let mount = mount_path.to_string_lossy().into_owned();
        validate_mount_argument(&mount)?;
        validate_stable_devices(&devices)?;

        let device_paths = stable_paths(&devices);
        match fs {
            FilesystemKind::Ext4 => {
                if devices.len() != 1 {
                    return Err(Error::InvalidArgument(format!(
                        "ext4 只支持单设备存储池，收到 {} 块设备",
                        devices.len()
                    )));
                }
                if profiles.is_some() {
                    return Err(Error::InvalidArgument(
                        "ext4 不支持 Btrfs profile".to_owned(),
                    ));
                }
            }
            FilesystemKind::Btrfs => {
                let profiles = profiles.ok_or_else(|| {
                    Error::InvalidArgument("Btrfs 必须显式给出 Data/Metadata profile".to_owned())
                })?;
                profiles.validate(devices.len())?;
            }
        }

        let mkfs = MkfsPlan {
            filesystem: fs,
            devices: device_paths.clone(),
            label: None,
            profiles: match fs {
                FilesystemKind::Ext4 => None,
                FilesystemKind::Btrfs => profiles,
            },
        };
        let mut steps = vec![mkfs.command()?];
        // Btrfs 多设备池只需用任一成员挂载，内核会按 UUID 自动组装其余设备。
        steps.push(mount_command(
            &device_paths[0],
            &mount,
            fs,
            &["noatime".to_owned()],
        )?);

        let data_profile = profiles.map(|profiles| profiles.data);
        let metadata_profile = profiles.map(|profiles| profiles.metadata);
        let mut fields = Map::new();
        fields.insert("kind".to_owned(), json!("create_pool"));
        fields.insert("name".to_owned(), json!(name));
        fields.insert("filesystem".to_owned(), json!(fs.as_str()));
        fields.insert("devices".to_owned(), json!(device_paths));
        fields.insert("mount_path".to_owned(), json!(mount));
        fields.insert("data_profile".to_owned(), json!(data_profile));
        fields.insert("metadata_profile".to_owned(), json!(metadata_profile));
        let plan_json = build_plan_json(fields, &steps);

        Ok(Self {
            name,
            fs,
            devices,
            mount_path,
            data_profile,
            metadata_profile,
            steps,
            plan_json,
        })
    }

    /// 授权目标：全部成员的稳定标识（按加入顺序，逗号分隔）。
    #[must_use]
    pub fn authorization_target(&self) -> String {
        join_targets(&self.devices)
    }

    /// 计算操作摘要；Core 与 Helper 必须使用同一份 `plan_json`。
    #[must_use]
    pub fn digest(&self, op: OperationKind) -> String {
        operation_digest(op, &self.authorization_target(), &self.plan_json)
    }
}

/// 显式导入已有 ext4 / Btrfs（绝不自动接管，§21.3）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ImportPoolPlan {
    pub name: String,
    pub fs: FilesystemKind,
    /// 已有文件系统的 UUID，作为导入后的稳定标识。
    pub fs_uuid: String,
    pub devices: Vec<StableDeviceId>,
    pub mount_path: PathBuf,
    /// Btrfs 的 profile 可能无法在导入前确定，允许 `None`。
    pub profiles: Option<BtrfsProfiles>,
    pub steps: Vec<CommandSpec>,
    pub plan_json: Value,
}

impl ImportPoolPlan {
    /// 构造导入计划：探测 UUID 后按 `UUID=` 挂载。
    pub fn new(
        name: impl Into<String>,
        fs: FilesystemKind,
        fs_uuid: impl Into<String>,
        devices: Vec<StableDeviceId>,
        mount_path: impl Into<PathBuf>,
        profiles: Option<BtrfsProfiles>,
    ) -> Result<Self> {
        let name = name.into().trim().to_owned();
        validate_plan_name(&name)?;
        let fs_uuid = fs_uuid.into().trim().to_owned();
        validate_fs_uuid(&fs_uuid)?;
        let mount_path = mount_path.into();
        let mount = mount_path.to_string_lossy().into_owned();
        validate_mount_argument(&mount)?;
        validate_stable_devices(&devices)?;

        match fs {
            FilesystemKind::Ext4 => {
                if devices.len() != 1 {
                    return Err(Error::InvalidArgument(format!(
                        "ext4 只支持单设备存储池，收到 {} 块设备",
                        devices.len()
                    )));
                }
                if profiles.is_some() {
                    return Err(Error::InvalidArgument(
                        "ext4 不能携带 Btrfs profile".to_owned(),
                    ));
                }
            }
            FilesystemKind::Btrfs => {
                if let Some(profiles) = profiles {
                    profiles.validate(devices.len())?;
                }
            }
        }

        let device_paths = stable_paths(&devices);
        // 导入前先用 blkid 确认 UUID 与设备匹配，再按 UUID 挂载。
        let mut steps = vec![probe(&device_paths[0])?];
        steps.push(mount_command(
            &format!("UUID={fs_uuid}"),
            &mount,
            fs,
            &["noatime".to_owned()],
        )?);

        let mut fields = Map::new();
        fields.insert("kind".to_owned(), json!("import_pool"));
        fields.insert("name".to_owned(), json!(name));
        fields.insert("filesystem".to_owned(), json!(fs.as_str()));
        fields.insert("fs_uuid".to_owned(), json!(fs_uuid));
        fields.insert("devices".to_owned(), json!(device_paths));
        fields.insert("mount_path".to_owned(), json!(mount));
        fields.insert("profiles".to_owned(), json!(profiles));
        let plan_json = build_plan_json(fields, &steps);

        Ok(Self {
            name,
            fs,
            fs_uuid,
            devices,
            mount_path,
            profiles,
            steps,
            plan_json,
        })
    }

    #[must_use]
    pub fn authorization_target(&self) -> String {
        self.fs_uuid.clone()
    }

    #[must_use]
    pub fn digest(&self, op: OperationKind) -> String {
        operation_digest(op, &self.authorization_target(), &self.plan_json)
    }
}

/// 挂载一个已登记的存储池（不创建、不修改文件系统）。
///
/// 挂载源固定为 `UUID=<fs_uuid>`，因此改名/换盘序都不影响；挂载点必须显式给出。
/// 授权目标由调用方决定（`ovonas_common::rpc::storage_pool_record_target(fs_uuid)`），
/// 这里只提供计划与规范化 JSON，避免 Core / Helper 各自拼一份。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MountPlan {
    pub fs_uuid: String,
    pub filesystem: FilesystemKind,
    pub mount_path: PathBuf,
    pub steps: Vec<CommandSpec>,
    pub plan_json: Value,
}

impl MountPlan {
    /// 构造挂载计划；不做任何设备访问。
    pub fn new(
        fs_uuid: impl Into<String>,
        filesystem: FilesystemKind,
        mount_path: impl Into<PathBuf>,
    ) -> Result<Self> {
        let fs_uuid = fs_uuid.into().trim().to_owned();
        validate_fs_uuid(&fs_uuid)?;
        let mount_path = mount_path.into();
        let mount = mount_path.to_string_lossy().into_owned();
        validate_mount_argument(&mount)?;

        let source = format!("UUID={fs_uuid}");
        let steps = vec![mount_command(
            &source,
            &mount,
            filesystem,
            &["noatime".to_owned()],
        )?];

        let mut fields = Map::new();
        fields.insert("kind".to_owned(), json!("mount_pool"));
        fields.insert("filesystem".to_owned(), json!(filesystem.as_str()));
        fields.insert("fs_uuid".to_owned(), json!(fs_uuid));
        fields.insert("mount_path".to_owned(), json!(mount));
        let plan_json = build_plan_json(fields, &steps);

        Ok(Self {
            fs_uuid,
            filesystem,
            mount_path,
            steps,
            plan_json,
        })
    }

    /// 本计划绑定的文件系统 UUID（授权目标由调用方用
    /// `ovonas_common::rpc::storage_pool_record_target` 组装）。
    #[must_use]
    pub fn fs_uuid(&self) -> &str {
        &self.fs_uuid
    }
}

/// 销毁文件系统（卸载 + `wipefs`）；**不等于**删除 ovoNAS 管理记录。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DestroyPoolPlan {
    pub pool_id: Option<PoolId>,
    pub name: String,
    pub fs: FilesystemKind,
    pub fs_uuid: String,
    pub devices: Vec<StableDeviceId>,
    pub mount_path: PathBuf,
    pub steps: Vec<CommandSpec>,
    pub plan_json: Value,
}

impl DestroyPoolPlan {
    /// 从池记录构造销毁计划。
    pub fn from_pool(pool: &Pool) -> Result<Self> {
        Self::from_parts(
            pool.id,
            &pool.name,
            pool.filesystem,
            &pool.fs_uuid,
            &pool.members,
            &pool.mount_path,
        )
    }

    /// 从"已登记池"的字段构造销毁计划。
    ///
    /// Core 与 Helper 各自持有同一份池记录时都用它，`pool_id` 进入计划 JSON，
    /// 这样两边的摘要必然一致（`pool_id` 不是随机生成的）。
    pub fn from_parts(
        pool_id: PoolId,
        name: &str,
        filesystem: FilesystemKind,
        fs_uuid: &str,
        members: &[StableDeviceId],
        mount_path: &std::path::Path,
    ) -> Result<Self> {
        validate_plan_name(name)?;
        validate_fs_uuid(fs_uuid)?;
        validate_stable_devices(members)?;
        let mount = mount_path.to_string_lossy().into_owned();
        validate_mount_argument(&mount)?;

        let mut steps = vec![umount_command(&mount, false, false)?];
        for device in members {
            steps.push(crate::filesystem::wipe::wipefs(&device.as_path())?);
        }

        let devices = stable_paths(members);
        let mut fields = Map::new();
        fields.insert("kind".to_owned(), json!("destroy_pool"));
        fields.insert("pool_id".to_owned(), json!(pool_id.to_string()));
        fields.insert("name".to_owned(), json!(name));
        fields.insert("filesystem".to_owned(), json!(filesystem.as_str()));
        fields.insert("fs_uuid".to_owned(), json!(fs_uuid));
        fields.insert("devices".to_owned(), json!(devices));
        fields.insert("mount_path".to_owned(), json!(mount));
        let plan_json = build_plan_json(fields, &steps);

        Ok(Self {
            pool_id: Some(pool_id),
            name: name.to_owned(),
            fs: filesystem,
            fs_uuid: fs_uuid.to_owned(),
            devices: members.to_vec(),
            mount_path: mount_path.to_path_buf(),
            steps,
            plan_json,
        })
    }

    #[must_use]
    pub fn authorization_target(&self) -> String {
        self.fs_uuid.clone()
    }

    #[must_use]
    pub fn digest(&self, op: OperationKind) -> String {
        operation_digest(op, &self.authorization_target(), &self.plan_json)
    }
}

/// 只卸载存储池；不销毁文件系统、不删除记录。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UnmountPlan {
    pub pool_name: String,
    pub mount_path: PathBuf,
    pub steps: Vec<CommandSpec>,
    pub plan_json: Value,
}

impl UnmountPlan {
    /// 从池记录构造卸载计划。
    pub fn from_pool(pool: &Pool) -> Result<Self> {
        validate_plan_name(&pool.name)?;
        let mount = pool.mount_path.to_string_lossy().into_owned();
        validate_mount_argument(&mount)?;
        let steps = vec![umount_command(&mount, false, false)?];

        let mut fields = Map::new();
        fields.insert("kind".to_owned(), json!("unmount_pool"));
        fields.insert("pool_id".to_owned(), json!(pool.id.to_string()));
        fields.insert("name".to_owned(), json!(pool.name));
        fields.insert("mount_path".to_owned(), json!(mount));
        let plan_json = build_plan_json(fields, &steps);

        Ok(Self {
            pool_name: pool.name.clone(),
            mount_path: pool.mount_path.clone(),
            steps,
            plan_json,
        })
    }

    /// 只按名称 + 挂载点构造卸载计划（`pool_id` 不进入计划）。
    ///
    /// Core 与 Helper 都用它：卸载的目标是挂载点，不需要池记录里的随机 id，
    /// 因此两边独立构造也能得到同一份摘要。
    pub fn from_mount(pool_name: &str, mount_path: impl Into<PathBuf>) -> Result<Self> {
        validate_plan_name(pool_name)?;
        let mount_path = mount_path.into();
        let mount = mount_path.to_string_lossy().into_owned();
        validate_mount_argument(&mount)?;
        let steps = vec![umount_command(&mount, false, false)?];

        let mut fields = Map::new();
        fields.insert("kind".to_owned(), json!("unmount_pool"));
        fields.insert("name".to_owned(), json!(pool_name));
        fields.insert("mount_path".to_owned(), json!(mount));
        let plan_json = build_plan_json(fields, &steps);

        Ok(Self {
            pool_name: pool_name.to_owned(),
            mount_path,
            steps,
            plan_json,
        })
    }

    #[must_use]
    pub fn authorization_target(&self) -> String {
        self.mount_path.to_string_lossy().into_owned()
    }

    #[must_use]
    pub fn digest(&self, op: OperationKind) -> String {
        operation_digest(op, &self.authorization_target(), &self.plan_json)
    }
}

/// Btrfs scrub：前台运行（`-B`），由 Task Manager 记录结果。
///
/// 只允许对**已挂载**的池执行；挂载点来自池记录，不接受任意路径。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ScrubPlan {
    pub fs_uuid: String,
    pub mount_path: PathBuf,
    pub steps: Vec<CommandSpec>,
    pub plan_json: Value,
}

impl ScrubPlan {
    /// 构造 scrub 计划：`btrfs scrub start -B <mount_point>`。
    pub fn new(fs_uuid: impl Into<String>, mount_path: impl Into<PathBuf>) -> Result<Self> {
        let fs_uuid = fs_uuid.into().trim().to_owned();
        validate_fs_uuid(&fs_uuid)?;
        let mount_path = mount_path.into();
        let mount = mount_path.to_string_lossy().into_owned();
        validate_mount_argument(&mount)?;
        if mount == "/" {
            return Err(Error::InvalidArgument(
                "拒绝对 / 执行 scrub：请选择存储池的挂载点".to_owned(),
            ));
        }
        let steps = vec![crate::filesystem::btrfs::scrub_start(&mount, false)?];

        let mut fields = Map::new();
        fields.insert("kind".to_owned(), json!("scrub"));
        fields.insert("fs_uuid".to_owned(), json!(fs_uuid));
        fields.insert("mount_path".to_owned(), json!(mount));
        let plan_json = build_plan_json(fields, &steps);

        Ok(Self {
            fs_uuid,
            mount_path,
            steps,
            plan_json,
        })
    }

    #[must_use]
    pub fn fs_uuid(&self) -> &str {
        &self.fs_uuid
    }
}

/// 磁盘清空计划：签名擦除或完全清零（§21.3）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WipePlan {
    pub devices: Vec<StableDeviceId>,
    pub level: WipeLevel,
    pub steps: Vec<CommandSpec>,
    pub plan_json: Value,
}

impl WipePlan {
    /// 构造清空计划；每个设备按级别展开为 1 或 2 条命令。
    pub fn new(devices: Vec<StableDeviceId>, level: WipeLevel) -> Result<Self> {
        validate_stable_devices(&devices)?;
        let mut steps = Vec::new();
        for device in &devices {
            steps.extend(wipe_steps(&device.as_path(), level)?);
        }
        let device_paths = stable_paths(&devices);

        let mut fields = Map::new();
        fields.insert("kind".to_owned(), json!("wipe"));
        fields.insert("level".to_owned(), json!(level.as_str()));
        fields.insert("devices".to_owned(), json!(device_paths));
        let plan_json = build_plan_json(fields, &steps);

        Ok(Self {
            devices,
            level,
            steps,
            plan_json,
        })
    }

    /// 是否需要 Task Manager 进度与二次认证。
    #[must_use]
    pub fn is_high_risk(&self) -> bool {
        self.level.is_high_risk()
    }

    #[must_use]
    pub fn authorization_target(&self) -> String {
        join_targets(&self.devices)
    }

    #[must_use]
    pub fn digest(&self, op: OperationKind) -> String {
        operation_digest(op, &self.authorization_target(), &self.plan_json)
    }
}

/// 从零创建 GPT 分区表 + 单个 Linux 数据分区的计划。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PartitionPlan {
    pub device: StableDeviceId,
    pub steps: Vec<CommandSpec>,
    pub plan_json: Value,
}

impl PartitionPlan {
    /// 整盘创建 GPT 单分区；`sfdisk` 脚本经 stdin 发送，不经过 shell。
    pub fn new(device: StableDeviceId) -> Result<Self> {
        validate_stable_devices(std::slice::from_ref(&device))?;
        let path = device.as_path();
        let step = CommandSpec::new("sfdisk")
            .arg("--wipe")
            .arg("always")
            .arg("--wipe-partitions")
            .arg("always")
            .arg(&path)
            .with_stdin("label: gpt\n, , L\n");
        let steps = vec![step];
        let plan_json = build_plan_json(
            [
                ("kind".to_owned(), json!("partition_disk")),
                ("device".to_owned(), json!(path)),
            ]
            .into_iter()
            .collect(),
            &steps,
        );
        Ok(Self {
            device,
            steps,
            plan_json,
        })
    }

    #[must_use]
    pub fn authorization_target(&self) -> String {
        self.device.as_path()
    }

    #[must_use]
    pub fn digest(&self, op: OperationKind) -> String {
        operation_digest(op, &self.authorization_target(), &self.plan_json)
    }
}

/// 计划名称约束：与 [`Pool::validate`] 保持一致。
fn validate_plan_name(name: &str) -> Result<()> {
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
    Ok(())
}

/// 稳定标识的静态校验：非空、无 `/`、无空白、无重复。
fn validate_stable_devices(devices: &[StableDeviceId]) -> Result<()> {
    if devices.is_empty() {
        return Err(Error::InvalidPool("至少需要 1 块设备".to_owned()));
    }
    let mut seen = BTreeSet::new();
    for device in devices {
        let value = device.value().trim();
        if value.is_empty() || value.contains('/') || value.chars().any(char::is_whitespace) {
            return Err(Error::InvalidPool(format!(
                "设备稳定标识不合法：{}",
                device.value()
            )));
        }
        if !seen.insert(device.clone()) {
            return Err(Error::InvalidPool(format!("设备重复：{device}")));
        }
    }
    Ok(())
}

fn validate_fs_uuid(fs_uuid: &str) -> Result<()> {
    uuid::Uuid::parse_str(fs_uuid)
        .map_err(|_| Error::InvalidPool(format!("文件系统 UUID 不是合法 UUID：{fs_uuid}")))?;
    Ok(())
}

fn stable_paths(devices: &[StableDeviceId]) -> Vec<String> {
    devices.iter().map(StableDeviceId::as_path).collect()
}

fn join_targets(devices: &[StableDeviceId]) -> String {
    stable_paths(devices).join(",")
}

/// 把命令步骤转成 JSON，并附在计划对象里。
fn build_plan_json(mut fields: Map<String, Value>, steps: &[CommandSpec]) -> Value {
    let steps: Vec<Value> = steps
        .iter()
        .map(|step| json!({"program": step.program, "args": step.args}))
        .collect();
    fields.insert("steps".to_owned(), Value::Array(steps));
    canonicalize(Value::Object(fields))
}

/// 递归按键名排序，消除对象键顺序对摘要的影响；数组保持顺序。
fn canonicalize(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(String, Value)> = map.into_iter().collect();
            entries.sort_by(|left, right| left.0.cmp(&right.0));
            let sorted: Map<String, Value> = entries
                .into_iter()
                .map(|(key, value)| (key, canonicalize(value)))
                .collect();
            Value::Object(sorted)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(canonicalize).collect()),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::PoolStatus;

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
        pool.profiles = Some(BtrfsProfiles::new(BtrfsProfile::Raid1, BtrfsProfile::Raid1));
        pool.status = PoolStatus::Online;
        pool
    }

    #[test]
    fn create_plan_builds_mkfs_then_mount() {
        let plan = CreatePoolPlan::new(
            "media",
            FilesystemKind::Btrfs,
            vec![id("a"), id("b")],
            "/mnt/media",
            Some(BtrfsProfiles::new(BtrfsProfile::Raid1, BtrfsProfile::Raid1)),
        )
        .expect("plan");
        assert_eq!(plan.steps.len(), 2);
        assert_eq!(
            plan.steps[0].to_display(),
            "mkfs.btrfs -f -d raid1 -m raid1 \
             /dev/disk/by-id/ata-a /dev/disk/by-id/ata-b"
        );
        assert_eq!(
            plan.steps[1].to_display(),
            "mount -t btrfs -o noatime /dev/disk/by-id/ata-a /mnt/media"
        );
        assert_eq!(plan.data_profile, Some(BtrfsProfile::Raid1));
        assert_eq!(plan.metadata_profile, Some(BtrfsProfile::Raid1));
        assert_eq!(
            plan.authorization_target(),
            "/dev/disk/by-id/ata-a,/dev/disk/by-id/ata-b"
        );
    }

    #[test]
    fn create_plan_rejects_invalid_shapes() {
        let profiles = Some(BtrfsProfiles::new(BtrfsProfile::Raid1, BtrfsProfile::Raid1));
        // ext4 多设备。
        assert!(
            CreatePoolPlan::new(
                "x",
                FilesystemKind::Ext4,
                vec![id("a"), id("b")],
                "/mnt/x",
                None
            )
            .is_err()
        );
        // btrfs 没有 profile。
        assert!(
            CreatePoolPlan::new(
                "x",
                FilesystemKind::Btrfs,
                vec![id("a"), id("b")],
                "/mnt/x",
                None
            )
            .is_err()
        );
        // 设备数不足副本数。
        assert!(
            CreatePoolPlan::new(
                "x",
                FilesystemKind::Btrfs,
                vec![id("a")],
                "/mnt/x",
                profiles
            )
            .is_err()
        );
        // 重复设备。
        assert!(
            CreatePoolPlan::new(
                "x",
                FilesystemKind::Ext4,
                vec![id("a"), id("a")],
                "/mnt/x",
                None
            )
            .is_err()
        );
        // 挂载到 / 不允许。
        assert!(CreatePoolPlan::new("x", FilesystemKind::Ext4, vec![id("a")], "/", None).is_err());
    }

    #[test]
    fn import_plan_is_explicit_and_uses_uuid() {
        let plan = ImportPoolPlan::new(
            "old-data",
            FilesystemKind::Ext4,
            "11111111-2222-3333-4444-555555555555",
            vec![id("a")],
            "/mnt/old",
            None,
        )
        .expect("import");
        assert_eq!(plan.steps.len(), 2);
        assert_eq!(
            plan.steps[0].to_display(),
            "blkid -o udev /dev/disk/by-id/ata-a"
        );
        assert_eq!(
            plan.steps[1].to_display(),
            "mount -t ext4 -o noatime UUID=11111111-2222-3333-4444-555555555555 /mnt/old"
        );
        assert_eq!(plan.authorization_target(), plan.fs_uuid.clone());
        assert_eq!(plan.plan_json["kind"], json!("import_pool"));
        assert!(
            ImportPoolPlan::new(
                "bad",
                FilesystemKind::Ext4,
                "not-a-uuid",
                vec![id("a")],
                "/mnt/bad",
                None
            )
            .is_err()
        );
    }

    #[test]
    fn unmount_and_destroy_are_separate_plans() {
        let pool = btrfs_pool();
        let unmount = UnmountPlan::from_pool(&pool).expect("unmount");
        assert_eq!(unmount.steps.len(), 1);
        assert_eq!(unmount.steps[0].to_display(), "umount /mnt/media");

        let destroy = DestroyPoolPlan::from_pool(&pool).expect("destroy");
        assert_eq!(destroy.steps.len(), 3);
        assert_eq!(destroy.steps[0].program, "umount");
        assert_eq!(destroy.steps[1].program, "wipefs");
        assert_eq!(destroy.steps[2].program, "wipefs");
        assert_eq!(destroy.fs_uuid, pool.fs_uuid);
        assert_eq!(destroy.plan_json["kind"], json!("destroy_pool"));
        // 两个计划的摘要不同：卸载 ≠ 销毁。
        assert_ne!(
            unmount.digest(OperationKind::StoragePoolUnmount),
            destroy.digest(OperationKind::StoragePoolDestroy)
        );
    }

    #[test]
    fn wipe_plan_has_two_levels() {
        let signatures = WipePlan::new(vec![id("a")], WipeLevel::Signatures).expect("plan");
        assert_eq!(signatures.steps.len(), 1);
        assert!(!signatures.is_high_risk());
        assert_eq!(
            signatures.steps[0].to_display(),
            "wipefs -a /dev/disk/by-id/ata-a"
        );

        let full = WipePlan::new(vec![id("a"), id("b")], WipeLevel::FullZero).expect("plan");
        assert_eq!(full.steps.len(), 4);
        assert!(full.is_high_risk());
        assert_eq!(full.steps[1].program, "ovonas-zerofill");
        assert_eq!(full.steps[3].program, "ovonas-zerofill");
    }

    #[test]
    fn plan_json_is_stable_and_key_sorted() {
        let build = || {
            CreatePoolPlan::new(
                "media",
                FilesystemKind::Ext4,
                vec![id("a")],
                "/mnt/media",
                None,
            )
            .expect("plan")
        };
        let first = build();
        let second = build();
        assert_eq!(first.plan_json, second.plan_json);
        assert_eq!(
            first.digest(OperationKind::StoragePoolCreate),
            second.digest(OperationKind::StoragePoolCreate)
        );

        // 对象键递归有序：序列化后的文本与排序后的键序列一致。
        let object = first.plan_json.as_object().expect("object");
        let keys: Vec<&String> = object.keys().collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
        assert_eq!(
            first.plan_json["devices"][0],
            json!("/dev/disk/by-id/ata-a")
        );
        assert_eq!(first.plan_json["steps"][0]["program"], json!("mkfs.ext4"));

        // 语义变化必须改变摘要。
        let other = CreatePoolPlan::new(
            "media",
            FilesystemKind::Ext4,
            vec![id("a")],
            "/mnt/other",
            None,
        )
        .expect("plan");
        assert_ne!(
            first.digest(OperationKind::StoragePoolCreate),
            other.digest(OperationKind::StoragePoolCreate)
        );
    }

    #[test]
    fn plan_json_canonicalisation_sorts_nested_objects() {
        let value = json!({"z": 1, "a": {"y": 2, "b": 3}, "list": [{"d": 1, "c": 2}]});
        let canonical = canonicalize(value);
        let text = serde_json::to_string(&canonical).expect("serialize");
        assert_eq!(text, r#"{"a":{"b":3,"y":2},"list":[{"c":2,"d":1}],"z":1}"#);
    }

    #[test]
    fn stable_device_validation_rejects_duplicates_and_bad_values() {
        assert!(validate_stable_devices(&[]).is_err());
        assert!(validate_stable_devices(&[id("a"), id("a")]).is_err());
        assert!(validate_stable_devices(&[StableDeviceId::by_id("ata/a")]).is_err());
    }
}

#[cfg(test)]
mod registered_pool_plan_tests {
    use super::*;
    use crate::pool::PoolStatus;

    fn id(name: &str) -> StableDeviceId {
        StableDeviceId::by_id(format!("ata-{name}"))
    }

    #[test]
    fn mount_plan_uses_uuid_source_and_validated_path() {
        let plan = MountPlan::new(
            "11111111-2222-3333-4444-555555555555",
            FilesystemKind::Btrfs,
            "/mnt/media",
        )
        .expect("mount plan");
        assert_eq!(
            plan.steps[0].to_display(),
            "mount -t btrfs -o noatime UUID=11111111-2222-3333-4444-555555555555 /mnt/media"
        );
        assert_eq!(plan.plan_json["kind"], json!("mount_pool"));
        assert_eq!(plan.fs_uuid(), "11111111-2222-3333-4444-555555555555");

        // 挂载源不接受内核名以外的任意值：UUID 必须是合法 UUID。
        assert!(MountPlan::new("not-a-uuid", FilesystemKind::Ext4, "/mnt/x").is_err());
        // 拒绝挂载到 /。
        assert!(
            MountPlan::new(
                "11111111-2222-3333-4444-555555555555",
                FilesystemKind::Ext4,
                "/"
            )
            .is_err()
        );
        // 拒绝相对路径与 ..。
        assert!(
            MountPlan::new(
                "11111111-2222-3333-4444-555555555555",
                FilesystemKind::Ext4,
                "mnt/x"
            )
            .is_err()
        );
        assert!(
            MountPlan::new(
                "11111111-2222-3333-4444-555555555555",
                FilesystemKind::Ext4,
                "/mnt/../etc"
            )
            .is_err()
        );
    }

    #[test]
    fn scrub_plan_targets_mount_point_only() {
        let plan = ScrubPlan::new("11111111-2222-3333-4444-555555555555", "/mnt/media")
            .expect("scrub plan");
        assert_eq!(
            plan.steps[0].to_display(),
            "btrfs scrub start -B /mnt/media"
        );
        assert_eq!(plan.plan_json["kind"], json!("scrub"));
        assert_eq!(plan.fs_uuid(), "11111111-2222-3333-4444-555555555555");
        assert!(ScrubPlan::new("11111111-2222-3333-4444-555555555555", "/").is_err());
        assert!(ScrubPlan::new("nope", "/mnt/media").is_err());
    }

    #[test]
    fn unmount_plan_can_be_built_without_pool_record() {
        let plan = UnmountPlan::from_mount("media", "/mnt/media").expect("unmount plan");
        assert_eq!(plan.steps[0].to_display(), "umount /mnt/media");
        assert_eq!(plan.plan_json["kind"], json!("unmount_pool"));
        assert_eq!(plan.plan_json["name"], json!("media"));
        // 计划里不含随机的 pool_id：两边独立构造摘要一致。
        assert!(plan.plan_json.get("pool_id").is_none());
        assert!(UnmountPlan::from_mount("media", "/").is_err());
        assert!(UnmountPlan::from_mount("", "/mnt/media").is_err());
    }

    #[test]
    fn destroy_plan_is_reproducible_from_fields() {
        let pool_id = PoolId::new();
        let members = vec![id("a"), id("b")];
        let mut pool = Pool::new(
            "media",
            "11111111-2222-3333-4444-555555555555",
            "/mnt/media",
            FilesystemKind::Btrfs,
            members.clone(),
        );
        pool.profiles = Some(BtrfsProfiles::new(BtrfsProfile::Raid1, BtrfsProfile::Raid1));
        pool.status = PoolStatus::Online;

        let from_record = DestroyPoolPlan::from_pool(&pool).expect("from pool");
        // 用同样的字段（不同 PoolId）构造：摘要必须由传入的 pool_id 决定。
        let rebuilt = DestroyPoolPlan::from_parts(
            pool.id,
            &pool.name,
            pool.filesystem,
            &pool.fs_uuid,
            &members,
            &pool.mount_path,
        )
        .expect("from parts");
        assert_eq!(from_record, rebuilt);
        assert_eq!(from_record.plan_json, rebuilt.plan_json);

        let other_id = DestroyPoolPlan::from_parts(
            pool_id,
            &pool.name,
            pool.filesystem,
            &pool.fs_uuid,
            &members,
            &pool.mount_path,
        )
        .expect("other id");
        assert_ne!(
            from_record.digest(OperationKind::StoragePoolDestroy),
            other_id.digest(OperationKind::StoragePoolDestroy),
            "不同的池标识必须得到不同摘要"
        );
        // 卸载 ≠ 销毁。
        let unmount = UnmountPlan::from_pool(&pool).expect("unmount");
        assert_ne!(unmount.plan_json, from_record.plan_json);
    }
}
