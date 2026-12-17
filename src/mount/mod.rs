//! `/proc/self/mountinfo`、`/etc/fstab` 解析与挂载命令构造。
//!
//! 只读部分：判断设备是否已挂载、只读挂载、挂载点归属。
//! 挂载/卸载本身属于高危操作，必须经 Helper（§21.1）；本模块只构造命令，
//! 不执行，并且拒绝把 `/dev/sdX` 这类内核名当作挂载源。

use std::collections::BTreeMap;

use crate::error::{Error, Result};
use crate::filesystem::{
    CommandSpec, FilesystemKind, validate_mount_argument, validate_mount_source,
};
use crate::host::HostFs;

const MOUNTINFO_PATH: &str = "proc/self/mountinfo";
const FSTAB_PATH: &str = "etc/fstab";
const DEV_DISK_BY_UUID: &str = "dev/disk/by-uuid";

/// 一条挂载记录。
///
/// 字段顺序见 `man 5 proc`：`mount_id parent_id major:minor root mount_point options
/// [optional_fields...] - fs_type source super_options`。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MountEntry {
    pub mount_id: u32,
    pub parent_id: u32,
    pub major_minor: String,
    pub root: String,
    pub mount_point: String,
    /// 挂载选项（第 6 列）。
    pub options: Vec<String>,
    /// `-` 之前的可选字段（`shared:X`、`master:X` 等）。
    pub optional_fields: Vec<String>,
    pub fs_type: String,
    pub source: String,
    /// 超级块选项（`-` 之后）。
    pub super_options: Vec<String>,
    /// 文件系统 UUID。
    ///
    /// mountinfo 本身不携带 UUID，纯解析时为 `None`；需要用
    /// [`read_mountinfo_annotated`] 通过 `/dev/disk/by-uuid` 反查填充。
    pub fs_uuid: Option<String>,
}

impl MountEntry {
    /// 是否只读挂载。挂载选项或超级块选项任一包含 `ro` 即为只读。
    #[must_use]
    pub fn is_read_only(&self) -> bool {
        self.options.iter().any(|option| option == "ro")
            || self.super_options.iter().any(|option| option == "ro")
    }

    /// 挂载源（设备或 `UUID=...`、`tmpfs` 等）。
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    /// 挂载点（已反转义）。
    #[must_use]
    pub fn mount_point(&self) -> &str {
        &self.mount_point
    }

    /// 是否是块设备挂载（`/dev/...`、`/dev/mapper/...`）。
    #[must_use]
    pub fn is_block_device(&self) -> bool {
        self.source.starts_with("/dev/")
    }

    /// 文件系统是否属于第一阶段支持的类型。
    #[must_use]
    pub fn filesystem(&self) -> Option<FilesystemKind> {
        FilesystemKind::from_name(&self.fs_type)
    }
}

/// 解析整个 mountinfo 文本。
pub fn parse_mountinfo(text: &str) -> Result<Vec<MountEntry>> {
    let mut entries = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let entry = parse_line(line).map_err(|detail| Error::Parse {
            path: MOUNTINFO_PATH.to_owned(),
            detail: format!("第 {} 行：{detail}", index + 1),
        })?;
        entries.push(entry);
    }
    Ok(entries)
}

fn parse_line(line: &str) -> std::result::Result<MountEntry, String> {
    let tokens: Vec<&str> = line.split(' ').filter(|token| !token.is_empty()).collect();
    if tokens.len() < 10 {
        return Err(format!("字段不足（{} 个）", tokens.len()));
    }
    let separator = tokens
        .iter()
        .position(|token| *token == "-")
        .ok_or_else(|| "缺少 - 分隔符".to_owned())?;
    if separator < 6 || tokens.len() < separator + 4 {
        return Err("分隔符位置或尾部字段数量不合法".to_owned());
    }
    let parse_id = |value: &str, field: &str| {
        value
            .parse::<u32>()
            .map_err(|_| format!("{field} 不是整数：{value}"))
    };
    Ok(MountEntry {
        mount_id: parse_id(tokens[0], "mount_id")?,
        parent_id: parse_id(tokens[1], "parent_id")?,
        major_minor: tokens[2].to_owned(),
        root: unescape(tokens[3]),
        mount_point: unescape(tokens[4]),
        options: split_options(tokens[5]),
        optional_fields: tokens[6..separator]
            .iter()
            .map(|value| (*value).to_owned())
            .collect(),
        fs_type: tokens[separator + 1].to_owned(),
        source: unescape(tokens[separator + 2]),
        super_options: split_options(&tokens[separator + 3..].join(",")),
        fs_uuid: None,
    })
}

fn split_options(value: &str) -> Vec<String> {
    value
        .split(',')
        .filter(|option| !option.is_empty())
        .map(|option| option.to_owned())
        .collect()
}

/// 反转义 mountinfo 的 `\040`（空格）、`\011`（制表）、`\012`（换行）、`\134`（反斜杠）。
///
/// 规则是三位八进制，但内核只产生上述四种；对其他八进制序列按通用规则解码。
#[must_use]
pub fn unescape(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = String::with_capacity(value.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\' && index + 3 < bytes.len() {
            let octal = &value[index + 1..index + 4];
            if octal.bytes().all(|byte| (b'0'..=b'7').contains(&byte)) {
                if let Ok(code) = u8::from_str_radix(octal, 8) {
                    out.push(char::from(code));
                    index += 4;
                    continue;
                }
            }
        }
        // 非转义字符按原样复制；value 是合法 UTF-8，逐字符推进。
        if let Some(ch) = value[index..].chars().next() {
            out.push(ch);
            index += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// 读取并解析 `/proc/self/mountinfo`。
pub fn read_mountinfo(host: &dyn HostFs) -> Result<Vec<MountEntry>> {
    let text = host.read(MOUNTINFO_PATH).map_err(|source| Error::Io {
        path: MOUNTINFO_PATH.to_owned(),
        source,
    })?;
    parse_mountinfo(&text)
}

/// 读取 mountinfo，并通过 `/dev/disk/by-uuid` 反查填充 `fs_uuid`。
///
/// 反查失败不影响解析结果：`fs_uuid` 保持 `None`，由调用方决定是否提示。
pub fn read_mountinfo_annotated(host: &dyn HostFs) -> Result<Vec<MountEntry>> {
    let mut entries = read_mountinfo(host)?;
    let by_uuid = uuid_by_kernel_name(host);
    for entry in &mut entries {
        entry.fs_uuid = resolve_fs_uuid(host, &by_uuid, &entry.source);
    }
    Ok(entries)
}

/// `/dev/disk/by-uuid` 反查：内核名 → UUID。
#[must_use]
pub fn uuid_by_kernel_name(host: &dyn HostFs) -> BTreeMap<String, String> {
    let mut index = BTreeMap::new();
    if let Ok(names) = host.list(DEV_DISK_BY_UUID) {
        for uuid in names {
            let Ok(target) = host.read_link(&format!("{DEV_DISK_BY_UUID}/{uuid}")) else {
                continue;
            };
            if let Some(name) = target.file_name().and_then(|name| name.to_str()) {
                if !name.is_empty() {
                    index.entry(name.to_owned()).or_insert(uuid);
                }
            }
        }
    }
    // Btrfs 多设备文件系统在 /dev/disk/by-uuid 下通常只给其中一个成员建链接；
    // 其余成员在 /sys/fs/btrfs/<uuid>/devices/<kernel-name> 里登记同一个 UUID。
    if let Ok(fs_uuids) = host.list("/sys/fs/btrfs") {
        for uuid in fs_uuids {
            if uuid.is_empty() {
                continue;
            }
            let Ok(devices) = host.list(&format!("/sys/fs/btrfs/{uuid}/devices")) else {
                continue;
            };
            for device in devices {
                if !device.is_empty() {
                    index.entry(device).or_insert_with(|| uuid.clone());
                }
            }
        }
    }
    index
}

fn resolve_fs_uuid(
    host: &dyn HostFs,
    by_uuid: &BTreeMap<String, String>,
    source: &str,
) -> Option<String> {
    if let Some(uuid) = source.strip_prefix("UUID=") {
        let uuid = uuid.trim();
        return (!uuid.is_empty()).then(|| uuid.to_owned());
    }
    if let Some(uuid) = source.strip_prefix("/dev/disk/by-uuid/") {
        return (!uuid.is_empty()).then(|| uuid.to_owned());
    }
    // `/dev/mapper/vg-root` 等符号链接先解析到内核名，再查表。
    let kernel_name = host
        .read_link(source)
        .ok()
        .and_then(|target| {
            target
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .or_else(|| {
            source
                .rsplit('/')
                .next()
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
        })?;
    by_uuid.get(&kernel_name).cloned()
}

/// fstab 条目（只保留 ovoNAS 关心的字段）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FstabEntry {
    pub source: String,
    pub mount_point: String,
    pub fs_type: String,
    pub options: Vec<String>,
    /// 是否只读挂载（`ro` 选项）。
    pub is_read_only: bool,
    /// `UUID=...` 源中的 UUID；其他形式为 `None`。
    pub fs_uuid: Option<String>,
}

/// 解析 `/etc/fstab`：跳过空行与注释，字段不足 4 个的行忽略。
///
/// 只做语法解析，不验证设备是否存在；`\040` 等转义按 mountinfo 同样规则还原。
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
        let options: Vec<String> = fields[3].split(',').map(str::to_owned).collect();
        let fs_uuid = fields[0]
            .strip_prefix("UUID=")
            .map(str::trim)
            .filter(|uuid| !uuid.is_empty())
            .map(str::to_owned);
        entries.push(FstabEntry {
            source: unescape(fields[0]),
            mount_point: unescape(fields[1]),
            fs_type: fields[2].to_owned(),
            is_read_only: options.iter().any(|option| option == "ro"),
            options,
            fs_uuid,
        });
    }
    entries
}

/// 读取并解析 `/etc/fstab`。
pub fn read_fstab(host: &dyn HostFs) -> Result<Vec<FstabEntry>> {
    let text = host.read(FSTAB_PATH).map_err(|source| Error::Io {
        path: FSTAB_PATH.to_owned(),
        source,
    })?;
    Ok(parse_fstab(&text))
}

/// 构造挂载命令：`mount -t <fs> [-o <opts>] <source> <mount_point>`。
///
/// 挂载源必须是稳定标识（`UUID=` / `PARTUUID=` / by-id / mapper），
/// 拒绝 `/dev/sdX`；挂载点必须是绝对路径且不能是 `/`。
pub fn mount_command(
    source: &str,
    mount_point: &str,
    fs_type: FilesystemKind,
    options: &[String],
) -> Result<CommandSpec> {
    let source = validate_mount_source(source)?;
    let mount_point = validate_mount_argument(mount_point)?;
    if mount_point == "/" {
        return Err(Error::InvalidArgument(
            "拒绝把存储池挂载到 /（会覆盖系统根）".to_owned(),
        ));
    }
    let mut spec = CommandSpec::new("mount").arg("-t").arg(fs_type.as_str());
    let options = normalize_mount_options(options)?;
    if !options.is_empty() {
        spec = spec.arg("-o").arg(options.join(","));
    }
    Ok(spec.arg(source).arg(mount_point))
}

/// 构造卸载命令：`umount [-l] [-f] <mount_point>`。
///
/// 注意：util-linux 的 `umount` 没有 `--target`（`--target` 属于 `mount` / `findmnt`），
/// 因此这里使用经过校验的绝对挂载点；目标查询见 [`findmnt_target`]。
pub fn umount_command(mount_point: &str, lazy: bool, force: bool) -> Result<CommandSpec> {
    let mount_point = validate_mount_argument(mount_point)?;
    if mount_point == "/" {
        return Err(Error::InvalidArgument("拒绝卸载 /".to_owned()));
    }
    let mut spec = CommandSpec::new("umount");
    if lazy {
        spec = spec.arg("-l");
    }
    if force {
        spec = spec.arg("-f");
    }
    Ok(spec.arg(mount_point))
}

/// 查询某个路径所在的挂载点：`findmnt --target <path> ...`。
pub fn findmnt_target(path: &str) -> Result<CommandSpec> {
    let path = validate_mount_argument(path)?;
    Ok(CommandSpec::new("findmnt")
        .arg("--target")
        .arg(path)
        .arg("--output")
        .arg("SOURCE,TARGET,FSTYPE,OPTIONS")
        .arg("--noheadings"))
}

/// 校验并规范化挂载选项：每个选项必须是非空、无空白/控制字符的简单 token。
fn normalize_mount_options(options: &[String]) -> Result<Vec<String>> {
    let mut normalized = Vec::with_capacity(options.len());
    for option in options {
        let option = option.trim();
        if option.is_empty() {
            return Err(Error::InvalidArgument("挂载选项不能为空".to_owned()));
        }
        if option
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || ch == ',')
        {
            return Err(Error::InvalidArgument(format!(
                "挂载选项不合法（不能包含空白、逗号或控制字符）：{option}"
            )));
        }
        normalized.push(option.to_owned());
    }
    Ok(normalized)
}

/// 找到包含 `path` 的挂载点：最长前缀匹配（根挂载点兜底）。
#[must_use]
pub fn find_mount<'a>(entries: &'a [MountEntry], path: &str) -> Option<&'a MountEntry> {
    let target = normalize_mount_path(path);
    entries
        .iter()
        .filter(|entry| is_path_prefix(&normalize_mount_path(&entry.mount_point), &target))
        .max_by_key(|entry| normalize_mount_path(&entry.mount_point).len())
}

/// 按挂载源查询（精确匹配已反转义的 source）。
#[must_use]
pub fn find_by_source<'a>(entries: &'a [MountEntry], source: &str) -> Option<&'a MountEntry> {
    entries.iter().find(|entry| entry.source == source)
}

/// 按挂载点精确查询。
#[must_use]
pub fn find_by_mount_point<'a>(
    entries: &'a [MountEntry],
    mount_point: &str,
) -> Option<&'a MountEntry> {
    let target = normalize_mount_path(mount_point);
    entries
        .iter()
        .find(|entry| normalize_mount_path(&entry.mount_point) == target)
}

fn normalize_mount_path(path: &str) -> String {
    if path == "/" {
        return "/".to_owned();
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn is_path_prefix(parent: &str, child: &str) -> bool {
    if parent == "/" {
        return child.starts_with('/');
    }
    child == parent || child.starts_with(&format!("{parent}/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "\
22 1 0:21 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw
29 22 8:1 / /boot rw,relatime shared:12 - ext4 /dev/sda1 rw
30 22 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
31 30 259:3 / /mnt/my\\040disk rw,relatime shared:2 - btrfs /dev/nvme0n1p3 rw,compress=zstd
32 31 259:3 /sub /mnt/my\\040disk/sub ro,relatime shared:3 - btrfs /dev/nvme0n1p3 ro
33 22 0:25 / /run/media/with\\011tab rw,relatime shared:4 - tmpfs tmpfs rw,size=1024k
34 22 0:26 / /path/with\\134backslash rw - tmpfs tmpfs rw
35 22 0:27 / /efi vfat rw,relatime shared:9 - vfat /dev/nvme0n1p1 rw,fmask=0077
";

    #[test]
    fn parses_fields_and_separator() {
        let entries = parse_mountinfo(FIXTURE).expect("parse");
        assert_eq!(entries.len(), 8);
        let root = find_by_mount_point(&entries, "/").expect("root");
        assert_eq!(root.mount_id, 30);
        assert_eq!(root.parent_id, 22);
        assert_eq!(root.major_minor, "259:2");
        assert_eq!(root.fs_type, "ext4");
        assert_eq!(root.source, "/dev/nvme0n1p2");
        assert!(root.options.contains(&"rw".to_owned()));
        assert!(!root.is_read_only());
        assert!(root.is_block_device());
    }

    #[test]
    fn preserves_optional_fields() {
        let entries = parse_mountinfo(FIXTURE).expect("parse");
        let boot = find_by_mount_point(&entries, "/boot").expect("boot");
        assert_eq!(boot.optional_fields, vec!["shared:12".to_owned()]);
        assert_eq!(boot.super_options, vec!["rw".to_owned()]);
    }

    #[test]
    fn unescapes_space_tab_and_backslash() {
        let entries = parse_mountinfo(FIXTURE).expect("parse");
        assert!(find_by_mount_point(&entries, "/mnt/my disk").is_some());
        assert!(
            entries
                .iter()
                .any(|entry| entry.mount_point == "/run/media/with\ttab")
        );
        assert!(
            entries
                .iter()
                .any(|entry| entry.mount_point == "/path/with\\backslash")
        );
    }

    #[test]
    fn read_only_detection_uses_both_option_sets() {
        let entries = parse_mountinfo(FIXTURE).expect("parse");
        let sub = find_by_mount_point(&entries, "/mnt/my disk/sub").expect("sub");
        assert!(sub.is_read_only());
        let ro_super = MountEntry {
            mount_id: 1,
            parent_id: 0,
            major_minor: "8:0".to_owned(),
            root: "/".to_owned(),
            mount_point: "/x".to_owned(),
            options: vec!["rw".to_owned()],
            optional_fields: Vec::new(),
            fs_type: "ext4".to_owned(),
            source: "/dev/sdb1".to_owned(),
            super_options: vec!["ro".to_owned()],
            fs_uuid: None,
        };
        assert!(ro_super.is_read_only());
    }

    #[test]
    fn longest_prefix_wins() {
        let entries = parse_mountinfo(FIXTURE).expect("parse");
        assert_eq!(
            find_mount(&entries, "/mnt/my disk/sub/file.txt")
                .expect("nested")
                .mount_point,
            "/mnt/my disk/sub"
        );
        assert_eq!(
            find_mount(&entries, "/mnt/my disk/other")
                .expect("parent")
                .mount_point,
            "/mnt/my disk"
        );
        assert_eq!(
            find_mount(&entries, "/var/log/syslog")
                .expect("root")
                .mount_point,
            "/"
        );
        assert_eq!(
            find_mount(&entries, "/mnt/pool").expect("root").mount_point,
            "/"
        );
    }

    #[test]
    fn missing_separator_is_rejected() {
        let error = parse_mountinfo("1 2 3:4 / / rw shared:1 ext4 /dev/sda rw").expect_err("bad");
        match error {
            Error::Parse { detail, .. } => assert!(detail.contains("分隔符")),
            other => panic!("unexpected: {other}"),
        }
    }

    #[test]
    fn malformed_ids_are_rejected() {
        assert!(parse_mountinfo("x 2 3:4 / / rw - ext4 /dev/sda rw").is_err());
        assert!(parse_mountinfo("1 2 3:4 / / rw").is_err());
    }

    #[test]
    fn read_mountinfo_reports_io_errors() {
        use crate::host::FixtureHost;
        let host = FixtureHost::new();
        assert!(read_mountinfo(&host).is_err());
        let host = host.file("proc/self/mountinfo", FIXTURE);
        assert_eq!(read_mountinfo(&host).expect("mountinfo").len(), 8);
    }

    #[test]
    fn annotated_mountinfo_fills_fs_uuid() {
        use crate::host::FixtureHost;
        let host = FixtureHost::new()
            .file("proc/self/mountinfo", FIXTURE)
            .link(
                "dev/disk/by-uuid/11111111-2222-3333-4444-555555555555",
                "../../nvme0n1p2",
            )
            .link("dev/mapper/vg-root", "../dm-0")
            .link(
                "dev/disk/by-uuid/99999999-2222-3333-4444-555555555555",
                "../../dm-0",
            );
        let entries = read_mountinfo_annotated(&host).expect("annotated");
        let root = find_by_mount_point(&entries, "/").expect("root");
        assert_eq!(
            root.fs_uuid.as_deref(),
            Some("11111111-2222-3333-4444-555555555555")
        );
        // 未出现在 by-uuid 中的设备保持 None。
        assert_eq!(
            find_by_mount_point(&entries, "/boot")
                .expect("boot")
                .fs_uuid,
            None
        );
        assert_eq!(
            uuid_by_kernel_name(&host).get("dm-0").map(String::as_str),
            Some("99999999-2222-3333-4444-555555555555")
        );
    }

    #[test]
    fn fstab_parses_uuid_read_only_and_escapes() {
        let text = "\
# comment
UUID=11111111-2222-3333-4444-555555555555 /mnt/my\\040disk ext4 ro,noatime 0 2
/dev/sdb1 /data btrfs defaults 0 0
short line
";
        let entries = parse_fstab(text);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].mount_point, "/mnt/my disk");
        assert_eq!(
            entries[0].fs_uuid.as_deref(),
            Some("11111111-2222-3333-4444-555555555555")
        );
        assert!(entries[0].is_read_only);
        assert!(!entries[1].is_read_only);
        assert_eq!(entries[1].fs_uuid, None);
    }

    #[test]
    fn mount_command_uses_stable_source_and_options() {
        let spec = mount_command(
            "UUID=11111111-2222-3333-4444-555555555555",
            "/mnt/pool",
            FilesystemKind::Btrfs,
            &["noatime".to_owned(), "compress=zstd".to_owned()],
        )
        .expect("mount");
        assert_eq!(
            spec.to_display(),
            "mount -t btrfs -o noatime,compress=zstd \
             UUID=11111111-2222-3333-4444-555555555555 /mnt/pool"
        );
        // `/dev/sdX` 不能作为挂载源。
        assert!(mount_command("/dev/sdb1", "/mnt/pool", FilesystemKind::Ext4, &[]).is_err());
        // `/` 不允许被存储池覆盖。
        assert!(
            mount_command(
                "UUID=11111111-2222-3333-4444-555555555555",
                "/",
                FilesystemKind::Ext4,
                &[]
            )
            .is_err()
        );
        assert!(
            mount_command(
                "UUID=11111111-2222-3333-4444-555555555555",
                "/mnt/pool",
                FilesystemKind::Ext4,
                &["bad option".to_owned()]
            )
            .is_err()
        );
    }

    #[test]
    fn umount_and_findmnt_commands() {
        let spec = umount_command("/mnt/pool", true, false).expect("umount");
        assert_eq!(spec.to_display(), "umount -l /mnt/pool");
        let spec = umount_command("/mnt/pool", false, true).expect("umount");
        assert_eq!(spec.to_display(), "umount -f /mnt/pool");
        assert!(umount_command("/", false, false).is_err());
        assert!(umount_command("relative", false, false).is_err());

        let spec = findmnt_target("/mnt/pool").expect("findmnt");
        assert_eq!(
            spec.to_display(),
            "findmnt --target /mnt/pool --output SOURCE,TARGET,FSTYPE,OPTIONS --noheadings"
        );
    }

    #[test]
    fn read_fstab_requires_the_file() {
        use crate::host::FixtureHost;
        assert!(read_fstab(&FixtureHost::new()).is_err());
        let host =
            FixtureHost::new().file("etc/fstab", "/dev/disk/by-id/ata-x /mnt/x ext4 ro 0 0\n");
        let entries = read_fstab(&host).expect("fstab");
        assert_eq!(entries.len(), 1);
        assert!(entries[0].is_read_only);
    }

    #[test]
    fn unescape_handles_general_octal_and_plain_text() {
        assert_eq!(unescape("a\\040b"), "a b");
        assert_eq!(unescape("a\\011b"), "a\tb");
        assert_eq!(unescape("a\\012b"), "a\nb");
        assert_eq!(unescape("a\\134b"), "a\\b");
        assert_eq!(unescape("plain"), "plain");
        assert_eq!(unescape("trailing\\04"), "trailing\\04");
    }
}
