//! 只读宿主机视图（测试接缝）。
//!
//! §16 的模块划分里没有这一层，它是 `device` / `mount` / `safety` 共用的**只读**
//! 文件系统抽象。存在的理由只有两个：
//!
//! 1. 把所有路径统一解释为"相对某个根目录"（生产环境是 `/`），测试里换成内嵌 fixture，
//!    这样设备发现与系统盘判定不依赖真实硬件；
//! 2. 把"读取"这一动作显式化：本 crate 只读文件、只构造命令参数，**不执行**任何特权命令。
//!
//! 生产代码始终使用 [`RealHost`]；测试使用 `FixtureHost`（仅 `cfg(test)`）。

use std::io;
use std::path::{Path, PathBuf};

/// 只读宿主机视图。
pub trait HostFs: std::fmt::Debug {
    /// 以 UTF-8 读取整个文件。
    fn read(&self, path: &str) -> io::Result<String>;

    /// 列出目录项的**文件名**（不含路径），顺序由实现决定。
    fn list(&self, path: &str) -> io::Result<Vec<String>>;

    /// 读取符号链接目标（不跟随到最终实体）。
    fn read_link(&self, path: &str) -> io::Result<PathBuf>;

    /// 路径是否存在（跟随符号链接的常规语义不重要，这里只用于 sysfs 属性探测）。
    fn exists(&self, path: &str) -> bool;

    /// 读取可选文件：`NotFound` 视为 `None`，其他错误照常返回。
    fn read_optional(&self, path: &str) -> io::Result<Option<String>> {
        match self.read(path) {
            Ok(text) => Ok(Some(text)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// 读取并去除首尾空白；空文件视为 `None`。常见于 sysfs 单值属性。
    fn read_trimmed(&self, path: &str) -> Option<String> {
        self.read(path)
            .ok()
            .map(|text| text.trim().to_owned())
            .filter(|text| !text.is_empty())
    }
}

/// 真实宿主机；`root` 默认为 `/`。
#[derive(Debug, Clone)]
pub struct RealHost {
    root: PathBuf,
}

impl RealHost {
    #[must_use]
    pub fn new() -> Self {
        Self::rooted("/")
    }

    /// 以指定根目录读取（便于集成测试用临时目录伪造 sysfs）。
    #[must_use]
    pub fn rooted(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn resolve(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }
}

impl Default for RealHost {
    fn default() -> Self {
        Self::new()
    }
}

impl HostFs for RealHost {
    fn read(&self, path: &str) -> io::Result<String> {
        std::fs::read_to_string(self.resolve(path))
    }

    fn list(&self, path: &str) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in std::fs::read_dir(self.resolve(path))? {
            let entry = entry?;
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        Ok(names)
    }

    fn read_link(&self, path: &str) -> io::Result<PathBuf> {
        std::fs::read_link(self.resolve(path))
    }

    fn exists(&self, path: &str) -> bool {
        self.resolve(path).symlink_metadata().is_ok()
    }
}

#[cfg(test)]
mod fixture {
    use super::HostFs;
    use std::collections::{BTreeMap, BTreeSet};
    use std::io;
    use std::path::PathBuf;

    /// 内存文件系统，用于内嵌 fixture 测试。
    #[derive(Debug, Default)]
    pub struct FixtureHost {
        files: BTreeMap<String, String>,
        links: BTreeMap<String, PathBuf>,
        dirs: BTreeSet<String>,
    }

    impl FixtureHost {
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        #[must_use]
        pub fn file(mut self, path: &str, contents: &str) -> Self {
            let key = normalize(path);
            self.register_parents(&key);
            self.files.insert(key, contents.to_owned());
            self
        }

        #[must_use]
        pub fn link(mut self, path: &str, target: &str) -> Self {
            let key = normalize(path);
            self.register_parents(&key);
            self.links.insert(key, PathBuf::from(target));
            self
        }

        fn register_parents(&mut self, key: &str) {
            let mut current = key.to_owned();
            while let Some((parent, _)) = current.rsplit_once('/') {
                if parent.is_empty() {
                    break;
                }
                self.dirs.insert(parent.to_owned());
                current = parent.to_owned();
            }
        }
    }

    fn normalize(path: &str) -> String {
        path.trim_start_matches('/')
            .trim_end_matches('/')
            .to_owned()
    }

    impl HostFs for FixtureHost {
        fn read(&self, path: &str) -> io::Result<String> {
            let key = normalize(path);
            self.files.get(&key).cloned().ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, format!("fixture 中没有文件 {key}"))
            })
        }

        fn list(&self, path: &str) -> io::Result<Vec<String>> {
            let prefix = normalize(path);
            let prefix = format!("{prefix}/");
            let mut names = BTreeSet::new();
            for key in self
                .files
                .keys()
                .chain(self.links.keys())
                .chain(self.dirs.iter())
            {
                if let Some(rest) = key.strip_prefix(&prefix) {
                    if let Some((name, _)) = rest.split_once('/') {
                        names.insert(name.to_owned());
                    } else if !rest.is_empty() {
                        names.insert(rest.to_owned());
                    }
                }
            }
            if names.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("fixture 中没有目录 {prefix}"),
                ));
            }
            Ok(names.into_iter().collect())
        }

        fn read_link(&self, path: &str) -> io::Result<PathBuf> {
            let key = normalize(path);
            self.links.get(&key).cloned().ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, format!("fixture 中没有链接 {key}"))
            })
        }

        fn exists(&self, path: &str) -> bool {
            let key = normalize(path);
            self.files.contains_key(&key)
                || self.links.contains_key(&key)
                || self.dirs.contains(&key)
        }
    }
}

#[cfg(test)]
pub use fixture::FixtureHost;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn real_host_resolves_under_root() {
        let host = RealHost::rooted("/tmp/demo-root");
        assert_eq!(host.root(), Path::new("/tmp/demo-root"));
    }

    #[test]
    fn fixture_distinguishes_files_links_and_dirs() {
        let host = FixtureHost::new()
            .file("sys/class/block/sda/size", "1000\n")
            .link("dev/disk/by-id/ata-demo", "../../sda");

        assert_eq!(
            host.read("sys/class/block/sda/size").expect("read"),
            "1000\n"
        );
        assert_eq!(
            host.read_trimmed("sys/class/block/sda/size").as_deref(),
            Some("1000")
        );
        assert!(host.exists("dev/disk/by-id/ata-demo"));
        assert!(!host.exists("sys/class/block/sdb"));
        assert_eq!(
            host.list("sys/class/block").expect("list"),
            vec!["sda".to_owned()]
        );
        assert_eq!(
            host.read_link("dev/disk/by-id/ata-demo").expect("link"),
            PathBuf::from("../../sda")
        );
        assert_eq!(
            host.read("missing").map_err(|error| error.kind()),
            Err(io::ErrorKind::NotFound)
        );
    }
}
