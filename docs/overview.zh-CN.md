# Nahwa 简体中文概览

[English README](../README.md) · [构建说明](../README.md#build-from-source) · [Actrium OS](../images/actrium-os/README.md)

Nahwa 负责受保护的 OCI 启动、硬件取证和设备租约约束。Actrium 提供签名包、OCI IPC、调度和 Realm 身份等通用接口。Loran Verifier 根据当前部署、租约、身份和证据作出准入决定。首个硬件配置面向 Linux x86-64、TDX 和一张独占的 NVIDIA H20 机密计算加速卡。[架构与依赖](architecture.md)

## 实施顺序

1. 在获准的 Linux CVM 上验收签名 OCI、远程证明和加密服务。验证 ASP 分配、启动器隔离、真实 Actor 持钥证明、独立 Viewer、模型读取、推理、续期、撤销和清理。[第一阶段](qualification.md#phase-1-end-to-end-remote-attestation)
2. 使用 Ubuntu 24.04 和 mkosi 26 构建 Actrium OS 0.1.0-rc.1。读回签名镜像并完成隔离启动验证，再在独立原生 CVM 上重新注册、批准新的度量基线和复跑验收。[第二阶段](qualification.md#phase-2-actrium-os-migration) · [中文构建方案](actrium-os-build.zh-CN.md)

能力验收可以在本地生成合成输入。测试数据、输出和验收记录保留在受控环境中。[验收方法](qualification.md)

## 运行组件和权限

| 组件 | 职责 |
| --- | --- |
| ASP Agent 和可信启动器 | 核对部署与租约，验签、启动 rootless Syd OCI、隔离设备和回收资源 |
| Nahwa Collector | 在受限子进程中采集经挑战绑定的 CPU 和加速卡证据 |
| Loran Verifier 和 Nahwa Appraiser | Loran 注入 Rust Appraiser 获取经验证的硬件事实，由 Verifier 作最终准入决定 |
| 轻量 `actr` Runtime | 由 Nahwa 在独立仓库中组合 Actrium 公开的 Hyper 和协议接口编译，使用 `actr oci managed-relay` 提供中继 |
| 操作员工具 | 可选构建功能启用 `actr confidential`，提供受限的审批、检查、恢复和证据诊断 |

Runtime 独立版本化，ASP Agent、Collector 与 Loran 继续保持各自的权限边界。Actrium 可独立构建，无需引入 Nahwa。[公开接口](loran-verifier.md#public-integration-points)

## 证明结果的两个用途

启动器用 `runtime-admission` 授权只读模型视图。模型和引擎就绪后，`serve-session` 需要独立的挑战、当前运行时准入记录和精确的 Peer–Guest 通道绑定。共置验证模式使用独立注册的 Viewer 和经认证的 Hyper 线路。[外部 Front](external-front.md) 独立持有私钥，必须匹配同一 Realm 和获准的 Actor 类型，每次续期都需重新证明持钥。

`default-v1` 对每次挑战产生一个决策。满足其他必要检查时，适用以下四种组合。[完整策略](loran-verifier.md#default-v1-admission)

| 已认证 CPU TCB | 设备物理归属 | 决策 | 签名警告顺序 |
| --- | --- | --- | --- |
| `UpToDate` | `Verified` | `ALLOW` | 无 |
| `UpToDate` | `Unknown` | `ALLOW` | `GPU_PHYSICAL_BINDING_UNKNOWN` |
| `OutOfDate` | `Verified` | `ALLOW` | `CPU_TCB_OUT_OF_DATE` |
| `OutOfDate` | `Unknown` | `ALLOW` | `CPU_TCB_OUT_OF_DATE`、`GPU_PHYSICAL_BINDING_UNKNOWN` |

签名结果保留已认证的安全公告。缺少必要证据、校验失败、硬件声明相互矛盾、证书撤销或授权过期时拒绝签发有效准入。GPU OCSP 必须返回经核验的有效状态。只有明确批准的特定开发部署才允许缺少其有效期。当前策略适用于获准的公开数据范围，私密提示、私密模型和密钥发放不在该范围内。

## 镜像和模型

Actrium OS 提供不可变的基础系统、启动链和独立签名的 Runtime。工作负载使用存于本地 spool 的签名 ZIP64 `.actr` 包，Actrium 对完整归档和 OCI 层解包分别设置 128 GiB 和 256 GiB 的上限。Nahwa 还对代码、模型和运行时分别设置更低的限额。包内包含 OCI 层、工作负载用户空间、模型索引和每份模型资源。启动器校验归档后经 FUSE 从原归档按范围只读提供获准的模型。工作负载自身携带 Python 或其他推理依赖。宿主只提供授权设备和批准的驱动库。[归档和启动契约](rust-migration.md#large-artifacts-and-protected-launch)

发布候选的 QEMU 和磁盘回读验收覆盖明确的预发布范围。原生 CVM 支持和硬件结论由独立原生验收确认。[系统验收](qualification.md#phase-2-actrium-os-migration)

## 从源码到候选镜像

按照[源码构建说明](../README.md#build-from-source)准备固定版本的 Actrium 和 dstack。运行时与操作员工具使用不同的 Cargo target 目录。[`actr confidential` 的证据命令](evidence-cli.md)用于检查格式、验证硬件证据或审计历史签名，不能签发准入授权。

在准备好可信输入与外置密钥的 Linux 构建机上，使用以下命令之一。

```sh
images/actrium-os/actrium-os build --config "$BUILD_CONFIG"
images/actrium-os/actrium-os verify --config "$VERIFY_CONFIG"
```

当前版本为未注册的候选镜像。原生 CVM 验收和二进制再分发审查仍待完成。获准分发的镜像、验证包与摘要将通过 [GitHub Releases](https://github.com/Actrium/nahwa/releases) 提供。已安装到工作盘的[独立 Runtime](runtime-update.md) 可在停止服务、撤销授权并回收设备后切换版本，下一次启动仍须重新度量和授权。

自有代码采用 [Apache-2.0](../LICENSE)，第三方组件遵循[各自的许可](../THIRD_PARTY.md)。提交前安装[本地检查](../CONTRIBUTING.md)，不要把真实测试输入输出、部署参数或密钥加入版本库。
