//! `/proc/self/mountinfo` 解析与挂载查询。
//!
//! 只读：用于判断设备是否已挂载、只读挂载、以及挂载点归属。
//! 挂载/卸载本身属于高危操作，必须经 Helper（§21.1），本模块不产生任何挂载命令。

use crate::error::{Error, Result};
use crate::host::HostFs;

const MOUNTINFO_PATH: &str = "proc/self/mountinfo";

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
    fn unescape_handles_general_octal_and_plain_text() {
        assert_eq!(unescape("a\\040b"), "a b");
        assert_eq!(unescape("a\\011b"), "a\tb");
        assert_eq!(unescape("a\\012b"), "a\nb");
        assert_eq!(unescape("a\\134b"), "a\\b");
        assert_eq!(unescape("plain"), "plain");
        assert_eq!(unescape("trailing\\04"), "trailing\\04");
    }
}
