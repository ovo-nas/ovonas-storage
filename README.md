# ovonas-storage

ovoNAS 存储纯逻辑：设备发现、SMART 解析、文件系统命令构造、挂载解析、存储池操作计划、
系统盘安全判定。**不执行任何特权命令、不依赖硬件、没有 `unsafe`。**

本仓库是 [ovoNAS](https://github.com/ovo-nas/ovonas) 多仓库布局中的一个部件，可独立构建、测试与发版。
Core / Helper / CLI 只把它当作"数据与命令构造"库；真正的执行与授权判定必须发生在 Root Helper。

## 能力范围

- **设备发现**：解析 `/sys/class/block`、`/sys/block/*/{size,removable,rota,ro,slaves,holders}`、
  `/dev/disk/by-{id,partuuid,uuid}`；稳定标识按 by-id（wwn/nvme-eui > ata/nvme > scsi >
  usb/virtio/mmc）→ PARTUUID → UUID 排序；没有稳定标识的整盘拒绝作为授权目标。
- **SMART**：容错解析 `smartctl -j` 的 ATA / NVMe 子集（健康、温度、通电时间、坏道/CRC、
  NVMe 磨损与介质错误），字段缺失或类型异常只降级为 `None`。
- **文件系统**：ext4 / Btrfs 的创建、检查、容量、scrub、balance、子卷、快照、设备增删、
  `wipefs` 与完全清零；Btrfs Data/Metadata profile 独立校验，明确拒绝 RAID5/6；
  `btrfs filesystem usage` 原始文本解析与保守容量估算。
- **挂载**：解析 `/proc/self/mountinfo` 与 `/etc/fstab`，构造 `mount` / `umount` 命令；
  拒绝 `/dev/sdX` 作为挂载源或授权目标。
- **操作计划**：`CreatePoolPlan` / `ImportPoolPlan` / `DestroyPoolPlan` / `UnmountPlan` /
  `WipePlan`，计划 JSON 递归按键排序，可直接用于 `ovonas_common::rpc::operation_digest`。
- **系统盘保护**：根/boot/efi/swap、内核 `root=`/`rootfstype=`、fstab、LVM/LUKS/DM
  `slaves`/`holders` 依赖链；三级判定只判定不授权，Helper 必须独立重新判定。

## 构建

内部依赖以并列目录的 `path` 形式声明，因此本地需要把依赖仓库检出到同级目录：

```text
work/
├── ovonas-common/
└── ovonas-storage/
```

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

## 版本

当前 `0.1.0`。内部依赖按 Git tag `v0.1.0` 对齐；
跨仓库改动请先发依赖仓库的新 tag，再更新本仓库的 `path`/`tag`。

## 许可

AGPL-3.0-or-later，见 [LICENSE](LICENSE)。
