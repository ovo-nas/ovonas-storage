# ovonas-storage

ovoNAS 存储纯逻辑：设备发现、SMART 解析、文件系统命令构造、挂载解析、存储池/擦除计划与系统盘安全判定。**不执行任何特权命令、不依赖硬件、没有 `unsafe`。**

Core / Helper / CLI 只把它当作数据与命令构造库；真正的执行与授权判定发生在 Root Helper。

## 能力范围

- **设备发现**：解析 `/sys/class/block` 与 `/dev/disk/by-{id,partuuid,uuid}`，生成稳定标识；不支持稳定标识的整盘拒绝作为授权目标。
- **SMART**：容错解析 `smartctl -j` 的 ATA / NVMe 子集（健康、温度、通电时间、磨损等）。
- **UUID 映射**：`/dev/disk/by-uuid` 反查，并补充 `/sys/fs/btrfs/<uuid>/devices/*`，修复 Btrfs 多设备只有单个成员出现在 by-uuid 时的挂载校验问题。
- **文件系统**：ext4 / Btrfs 的创建、检查、scrub、容量、wipefs、完全清零；Btrfs Data/Metadata profile 独立校验；RAID5/6 禁用。
- **挂载**：解析 `/proc/self/mountinfo` 与 `/etc/fstab`；构造 `mount`/`umount`；拒绝 `/dev/sdX`。
- **操作计划**：`CreatePoolPlan` / `ImportPoolPlan` / `DestroyPoolPlan` / `UnmountPlan` / `WipePlan` / `PartitionPlan`；Btrfs `device_add`/`device_remove` 命令构造；计划 JSON 规范化后可直接计算 `operation_digest`。
- **系统盘保护**：根/boot/efi/swap、内核 `root=`/`rootfstype=`、fstab、LVM/LUKS/DM `slaves`/`holders` 依赖链；只判定，Helper 执行前会独立重扫复检。

## 构建

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

## 版本与许可

当前 `0.1.0`（Demo 基线）。AGPL-3.0-or-later，见 [LICENSE](LICENSE)。
