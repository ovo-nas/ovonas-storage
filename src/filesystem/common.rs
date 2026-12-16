//! 文件系统公共类型与命令构造。
//!
//! 本模块只产出**纯数据** [`CommandSpec`]：程序名 + 参数，不执行、不触碰设备。
//! 真正执行只能发生在 Root Helper，并且必须重新校验设备身份与安全等级（§4.7 / §21.1）。
//!
//! [`CommandSpec::to_display`] 用于审计日志与"操作计划预览"，因此需要对含空白/特殊字符的
//! 参数做 shell 风格引用，避免审计文本与真实 argv 不一致。

use crate::error::{Error, Result};
use ovonas_common::error::codes;

/// 第一阶段支持的文件系统（§4.1）。不支持 XFS / ZFS，也不做文件系统转换。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FilesystemKind {
    Ext4,
    Btrfs,
}

impl FilesystemKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ext4 => "ext4",
            Self::Btrfs => "btrfs",
        }
    }

    /// 从 `/proc/self/mountinfo` 或 `blkid` 的文件系统名解析；未知返回 `None`。
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "ext4" => Some(Self::Ext4),
            "btrfs" => Some(Self::Btrfs),
            _ => None,
        }
    }

    #[must_use]
    pub fn all() -> &'static [Self] {
        &[Self::Ext4, Self::Btrfs]
    }

    /// 是否支持多设备（只有 Btrfs 支持，§4.2）。
    #[must_use]
    pub fn supports_multi_device(self) -> bool {
        matches!(self, Self::Btrfs)
    }

    #[must_use]
    pub fn mkfs_program(self) -> &'static str {
        match self {
            Self::Ext4 => "mkfs.ext4",
            Self::Btrfs => "mkfs.btrfs",
        }
    }

    #[must_use]
    pub fn check_program(self) -> &'static str {
        match self {
            Self::Ext4 => "e2fsck",
            Self::Btrfs => "btrfs",
        }
    }
}

impl std::fmt::Display for FilesystemKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 只读/修复的检查模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckMode {
    /// 只读检查，不做任何修改（`e2fsck -n` / `btrfs check --readonly`）。
    ReadOnly,
    /// 自动修复不交互（`e2fsck -p`），修复失败即中止。
    Preen,
    /// 强制修复；对 Btrfs 对应 `--repair`，属于高危操作。
    Repair,
}

/// 待执行的命令（程序 + 参数），**只是数据**。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    /// 可选 stdin 内容（例如 `sfdisk` 的分区表脚本）；默认 `None`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin: Option<String>,
}

impl CommandSpec {
    #[must_use]
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            stdin: None,
        }
    }

    #[must_use]
    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    /// 附带写入标准输入的内容（由执行器用 `run_with_stdin` 发送）。
    #[must_use]
    pub fn with_stdin(mut self, input: impl Into<String>) -> Self {
        self.stdin = Some(input.into());
        self
    }

    #[must_use]
    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    /// 审计用的一行表示；含特殊字符的参数用单引号转义。
    #[must_use]
    pub fn to_display(&self) -> String {
        let mut out = quote_argument(&self.program);
        for arg in &self.args {
            out.push(' ');
            out.push_str(&quote_argument(arg));
        }
        out
    }

    /// 参数里是否出现指定标志（用于"是否破坏性"的静态判断）。
    #[must_use]
    pub fn has_flag(&self, flag: &str) -> bool {
        self.args.iter().any(|arg| arg == flag)
    }
}

/// shell 风格引用：安全字符原样输出，其余用单引号包裹并把 `'` 转成 `'\''`。
fn quote_argument(value: &str) -> String {
    let safe = !value.is_empty()
        && value.chars().all(|ch| {
            ch.is_ascii_alphanumeric()
                || matches!(ch, '-' | '_' | '/' | '.' | ':' | '=' | ',' | '@' | '+')
        });
    if safe {
        return value.to_owned();
    }
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(ch);
        }
    }
    quoted.push('\'');
    quoted
}

/// 校验设备参数：必须是 `/dev` 下的绝对路径，且不能包含 `..`。
///
/// 这里**不**强制使用 by-id：构造命令时允许裸设备名（Helper 会重新校验授权目标），
/// 但拒绝明显可疑的输入，避免命令参数被注入到选项位置。
pub fn validate_device_argument(device: &str) -> Result<&str> {
    let trimmed = device.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidArgument("设备路径为空".to_owned()));
    }
    if !trimmed.starts_with('/') {
        return Err(Error::InvalidArgument(format!(
            "设备路径必须是绝对路径：{trimmed}"
        )));
    }
    if !trimmed.starts_with("/dev/") {
        return Err(Error::InvalidArgument(format!(
            "设备路径必须位于 /dev 下：{trimmed}"
        )));
    }
    if trimmed.split('/').any(|part| part == "..") {
        return Err(Error::InvalidArgument(format!(
            "设备路径不允许包含 ..：{trimmed}"
        )));
    }
    if trimmed.len() > 1 && trimmed.ends_with('/') {
        return Err(Error::InvalidArgument(format!(
            "设备路径不能以 / 结尾：{trimmed}"
        )));
    }
    Ok(trimmed)
}

/// 是否是不稳定命名（`/dev/sdX` 等）。仅用于提示，**不**作为授权依据（§21.3）。
#[must_use]
pub fn is_unstable_device_path(device: &str) -> bool {
    // 只对 `/dev/<name>` 这种**直接内核名**做判断；`/dev/disk/by-id/nvme-...`、
    // `/dev/mapper/...` 是稳定链接目录，其中 `nvme-` / `dm-` 前缀不是内核名。
    if !device.starts_with("/dev/") {
        return false;
    }
    let rest = &device["/dev/".len()..];
    if rest.contains('/') {
        return false;
    }
    let name = rest;
    if name.starts_with("nvme")
        || name.starts_with("mmcblk")
        || name.starts_with("dm-")
        || name.starts_with("loop")
    {
        return true;
    }
    for prefix in ["sd", "hd", "vd", "xvd"] {
        if let Some(rest) = name.strip_prefix(prefix) {
            return !rest.is_empty()
                && rest
                    .chars()
                    .all(|ch| ch.is_ascii_alphabetic() || ch.is_ascii_digit());
        }
    }
    false
}

/// 是否是稳定的设备规格：`/dev/disk/by-{id,partuuid,uuid}/...`、`/dev/mapper/...`，
/// 或内核挂载规格 `UUID=` / `PARTUUID=` / `LABEL=`。
///
/// `LABEL=` 只用于挂载源（允许），不作为破坏性操作的授权目标——标签可以重复、可以改。
#[must_use]
pub fn is_stable_device_spec(value: &str) -> bool {
    let value = value.trim();
    for prefix in ["UUID=", "PARTUUID=", "LABEL="] {
        if let Some(rest) = value.strip_prefix(prefix) {
            return !rest.trim().is_empty();
        }
    }
    value.starts_with("/dev/disk/by-id/")
        || value.starts_with("/dev/disk/by-partuuid/")
        || value.starts_with("/dev/disk/by-uuid/")
        || value.starts_with("/dev/mapper/")
}

/// 校验**授权目标**：必须是稳定标识，禁止 `/dev/sdX` / `/dev/nvme0n1` 等内核名（§21.3）。
///
/// 构造破坏性命令（`mkfs`、`wipefs`、`btrfs device add/remove`）时必须先经过这里。
/// Helper 仍然要独立校验一次，不能只相信 Core 传来的字符串。
pub fn validate_authorization_target(value: &str) -> Result<&str> {
    let trimmed = validate_device_argument(value)?;
    if is_unstable_device_path(trimmed) || !is_stable_device_spec(trimmed) {
        return Err(Error::DeviceNotStable {
            device: trimmed.to_owned(),
        });
    }
    Ok(trimmed)
}

/// 校验**挂载源**：允许稳定设备路径与 `UUID=` / `PARTUUID=` / `LABEL=` 规格，
/// 同样拒绝 `/dev/sdX`（挂错盘的代价同样不可接受）。
pub fn validate_mount_source(value: &str) -> Result<&str> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidArgument("挂载源为空".to_owned()));
    }
    if is_stable_device_spec(trimmed) {
        if trimmed.starts_with('/') {
            return validate_device_argument(trimmed);
        }
        return Ok(trimmed);
    }
    if trimmed.starts_with("/dev/disk/by-label/") {
        // 标签可以重复，但对**挂载源**来说 by-label 与 LABEL= 等价；
        // 破坏性操作仍必须走 `validate_authorization_target`（不接受标签）。
        return validate_device_argument(trimmed);
    }
    if trimmed.starts_with('/') {
        return Err(Error::DeviceNotStable {
            device: trimmed.to_owned(),
        });
    }
    Err(Error::InvalidArgument(format!(
        "挂载源必须是稳定标识（UUID= / by-id / mapper），收到：{trimmed}"
    )))
}

/// 容量查询：`df` 解析后的统一格式（字节单位，便于比较）。
///
/// Btrfs 优先用 `btrfs filesystem usage`（§19-9）；`df` 只作为跨文件系统的兜底。
pub fn df_usage(target: &str) -> Result<CommandSpec> {
    let target = if target.starts_with("/dev/") {
        validate_device_argument(target)?
    } else {
        validate_mount_argument(target)?
    };
    Ok(CommandSpec::new("df")
        .arg("-B1")
        .arg("--output=source,fstype,size,used,avail,target")
        .arg(target))
}

/// 校验挂载点参数：绝对路径、无 `..`。
pub fn validate_mount_argument(path: &str) -> Result<&str> {
    let trimmed = path.trim();
    if !trimmed.starts_with('/') {
        return Err(Error::InvalidArgument(format!(
            "挂载路径必须是绝对路径：{trimmed}"
        )));
    }
    if trimmed.split('/').any(|part| part == "..") {
        return Err(Error::InvalidArgument(format!(
            "挂载路径不允许包含 ..：{trimmed}"
        )));
    }
    Ok(trimmed)
}

/// 把 `mount_point` 与相对子路径拼成绝对路径；拒绝绝对路径与 `..`。
pub fn join_under(mount_point: &str, relative: &str) -> Result<String> {
    let mount = validate_mount_argument(mount_point)?.trim_end_matches('/');
    let relative = relative.trim();
    if relative.is_empty() {
        return Err(Error::InvalidArgument("子路径为空".to_owned()));
    }
    if relative.starts_with('/') {
        return Err(Error::InvalidArgument(format!(
            "子路径必须是相对路径：{relative}"
        )));
    }
    if relative.split('/').any(|part| part == "..") {
        return Err(Error::InvalidArgument(format!(
            "子路径不允许包含 ..：{relative}"
        )));
    }
    let relative = relative.strip_prefix("./").unwrap_or(relative);
    Ok(format!("{mount}/{relative}"))
}

/// 读取文件系统 UUID：`blkid -s UUID -o value <device>`（util-linux 依赖，见 §10）。
pub fn uuid_query(device: &str) -> Result<CommandSpec> {
    let device = validate_device_argument(device)?;
    Ok(CommandSpec::new("blkid")
        .arg("-s")
        .arg("UUID")
        .arg("-o")
        .arg("value")
        .arg(device))
}

/// 读取文件系统类型与 UUID 的完整探测：`blkid -o udev <device>`。
pub fn probe(device: &str) -> Result<CommandSpec> {
    let device = validate_device_argument(device)?;
    Ok(CommandSpec::new("blkid").arg("-o").arg("udev").arg(device))
}

/// 文件系统容量（字节）。两种文件系统的"权威来源"不同，见各自模块。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FilesystemUsage {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
}

impl FilesystemUsage {
    #[must_use]
    pub fn new(total_bytes: u64, used_bytes: u64, available_bytes: u64) -> Self {
        Self {
            total_bytes,
            used_bytes,
            available_bytes,
        }
    }

    /// 使用率（0–100）；0 容量时返回 0，避免除零。
    #[must_use]
    pub fn used_percent(&self) -> u8 {
        if self.total_bytes == 0 {
            return 0;
        }
        // 用 u128 避免 total * 100 溢出。
        let percent = u128::from(self.used_bytes) * 100 / u128::from(self.total_bytes);
        u8::try_from(percent.min(100)).unwrap_or(100)
    }
}

/// 把本模块的错误码映射成对外稳定机器码，供 Core 组装 `Problem`。
#[must_use]
pub fn error_code(error: &Error) -> &'static str {
    error.code()
}

/// 常见依赖缺失时的错误码（`§10`：缺依赖只禁用相关功能）。
#[must_use]
pub fn missing_dependency_code() -> &'static str {
    codes::UNAVAILABLE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_display_quotes_dangerous_arguments() {
        let spec = CommandSpec::new("mkfs.btrfs")
            .arg("-L")
            .arg("my pool")
            .arg("/dev/disk/by-id/ata-demo")
            .arg("it's");
        assert_eq!(
            spec.to_display(),
            "mkfs.btrfs -L 'my pool' /dev/disk/by-id/ata-demo 'it'\\''s'"
        );
    }

    #[test]
    fn command_display_keeps_simple_arguments_bare() {
        let spec = CommandSpec::new("btrfs").args(["-d", "raid1", "/dev/sda"]);
        assert_eq!(spec.to_display(), "btrfs -d raid1 /dev/sda");
    }

    #[test]
    fn device_arguments_must_live_under_dev() {
        assert!(validate_device_argument("/dev/disk/by-id/ata-x").is_ok());
        assert!(validate_device_argument("sda").is_err());
        assert!(validate_device_argument("/etc/passwd").is_err());
        assert!(validate_device_argument("/dev/../etc/shadow").is_err());
        assert_eq!(
            validate_device_argument("/dev/sda ").expect("valid"),
            "/dev/sda"
        );
    }

    #[test]
    fn unstable_path_detection_only_warns() {
        assert!(is_unstable_device_path("/dev/sda"));
        assert!(is_unstable_device_path("/dev/sdb1"));
        assert!(is_unstable_device_path("/dev/nvme0n1"));
        assert!(is_unstable_device_path("/dev/dm-0"));
        assert!(!is_unstable_device_path("/dev/disk/by-id/ata-demo"));
        // by-id 里的 `nvme-` / `scsi-` 前缀不是内核名（否则 NVMe 盘无法作为授权目标）。
        assert!(!is_unstable_device_path(
            "/dev/disk/by-id/nvme-Samsung_SSD_990_PRO_2TB_S7KHNJ0W512345"
        ));
        assert!(!is_unstable_device_path(
            "/dev/disk/by-id/nvme-eui.0025384b71b0d1f4"
        ));
        assert!(!is_unstable_device_path("/dev/mapper/vg-root"));
    }

    #[test]
    fn authorization_targets_must_be_stable() {
        assert!(validate_authorization_target("/dev/disk/by-id/ata-demo").is_ok());
        assert!(validate_authorization_target("/dev/disk/by-uuid/1111").is_ok());
        assert!(validate_authorization_target("/dev/mapper/vg-root").is_ok());
        assert!(validate_authorization_target("/dev/sda").is_err());
        assert!(validate_authorization_target("/dev/sda1").is_err());
        assert!(validate_authorization_target("/dev/nvme0n1").is_err());
        assert!(validate_authorization_target("UUID=1111").is_err());
        assert!(validate_authorization_target("/etc/passwd").is_err());
    }

    #[test]
    fn mount_sources_accept_uuid_but_not_kernel_names() {
        assert!(validate_mount_source("UUID=1111").is_ok());
        assert!(validate_mount_source("PARTUUID=abcd").is_ok());
        assert!(validate_mount_source("LABEL=data").is_ok());
        assert!(validate_mount_source("/dev/disk/by-id/ata-demo").is_ok());
        assert!(validate_mount_source("/dev/sdb1").is_err());
        assert!(validate_mount_source("sdb1").is_err());
        assert!(!is_stable_device_spec("/dev/sdb1"));
    }

    #[test]
    fn join_under_rejects_escapes() {
        assert_eq!(
            join_under("/mnt/pool", "sub/dir").expect("join"),
            "/mnt/pool/sub/dir"
        );
        assert!(join_under("/mnt/pool", "../etc").is_err());
        assert!(join_under("/mnt/pool", "/etc").is_err());
        assert!(join_under("mnt/pool", "sub").is_err());
    }

    #[test]
    fn usage_percent_is_saturating() {
        let usage = FilesystemUsage::new(0, 0, 0);
        assert_eq!(usage.used_percent(), 0);
        let usage = FilesystemUsage::new(200, 50, 150);
        assert_eq!(usage.used_percent(), 25);
        let usage = FilesystemUsage::new(100, 500, 0);
        assert_eq!(usage.used_percent(), 100);
    }

    #[test]
    fn filesystem_kind_round_trips() {
        for kind in FilesystemKind::all() {
            assert_eq!(FilesystemKind::from_name(kind.as_str()), Some(*kind));
        }
        assert_eq!(FilesystemKind::from_name("xfs"), None);
        assert!(!FilesystemKind::Ext4.supports_multi_device());
        assert!(FilesystemKind::Btrfs.supports_multi_device());
    }
}
