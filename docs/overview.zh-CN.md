# Nahwa 简体中文概览

[English README](../README.md) · [构建说明](../README.md#build-from-source) · [Actrium OS](../images/actrium-os/README.md)

Nahwa 负责受保护的 OCI 启动、硬件取证和设备租约约束。Actrium 提供签名包、OCI IPC、调度和 Realm 身份等通用接口。Loran Verifier 根据当前部署、租约、身份和证据作出准入决定。首个硬件配置面向 Linux x86-64、TDX 和一张独占的 NVIDIA H20 机密计算加速卡。[架构与依赖](architecture.md)

当前源码使用双包 Realm Profile，同时绑定签名 Front 和 OCI Service。浏览器运行 Front 并持有独立的 Viewer 凭据。CVM 只启动 Service，可在没有调用方在线时完成准入和就绪。迁移时须重新签发 [v3 审批和部署授权](serving-sessions.md)。

## 实施顺序

1. 在获准的 Linux CVM 上验收签名 OCI、远程证明和加密服务。验证 ASP 分配、启动器隔离、真实 Actor 持钥证明、无调用方时的服务就绪、调用方认证、模型读取、推理、续期、撤销和清理。[第一阶段](qualification.md#phase-1-end-to-end-remote-attestation)
2. 使用 Ubuntu 24.04 和 mkosi 26 构建 Actrium OS 0.1.0-alpha.10。读回签名镜像并完成隔离启动验证，再在独立原生 CVM 上重新注册、批准新的度量基线和复跑验收。[第二阶段](qualification.md#phase-2-actrium-os-migration) · [中文构建方案](actrium-os-build.zh-CN.md)

能力验收可以在本地生成合成输入。测试数据、输出和验收记录保留在受控环境中。[验收方法](qualification.md)

## 运行组件和权限

| 组件 | 职责 |
| --- | --- |
| `nahwa-provision` | 在首启时验证外置配置盘的两层签名，按授权准备可选存储、配置网络和初始化注册材料 |
| ASP Agent | 通过 `actr asp-agent run` 注册资源池、接收认证部署并获取签名服务包 |
| 可信启动器 | 分别用 `actr confidential broker` 和 `actr confidential workload` 处理特权请求和进程生命周期，核对租约与签名，启动 rootless Syd OCI、隔离设备并回收资源 |
| Nahwa Collector | 在受限子进程中采集经挑战绑定的 CPU 和加速卡证据 |
| Loran Verifier 和 Nahwa Appraiser | Loran 注入 Rust Appraiser 获取经验证的硬件事实，由 Verifier 作最终准入决定 |
| 轻量 `actr` Runtime | 由 Nahwa 在独立仓库中组合 Actrium 公开的 Hyper 和协议接口编译，使用 `actr oci managed-relay` 提供中继 |
| 操作员工具 | 可选构建功能启用 `actr confidential`，提供受限的审批、检查、恢复和证据诊断 |

内置 Runtime 保留单独签名、度量和只读分区，与 Agent、Launcher 一起随完整 OS 镜像升级。各角色使用同一套公开 CLI 接口，分别构建并在不同权限下运行。Actrium 可独立构建，无需引入 Nahwa。[公开接口](loran-verifier.md#public-integration-points)

## 证明结果的两个用途

启动器用 `runtime-admission` 授权只读模型视图。模型和引擎就绪后，`serve-session` 需要独立的挑战、当前运行时准入记录和精确的 Peer–Guest 通道绑定。服务无需客户端在线即可注册、取证、准入和就绪。Hyper 从真实请求中认证调用方，检查同一 Realm 内的精确 Actor 类型权限、路由和有效会话。会话对端另用 Ed25519 私钥证明持钥，每次续期均需新挑战。

[双包审批与会话协议](serving-sessions.md) 要求使用配套 Actrium SDK。签名域为 `actrium/asp-local-release/3`，`rpc_sha256` 绑定 Service 清单指定的 RPC 契约文件原始字节。受邀加入的 Realm 固定两个包的完整摘要、地址和类型，Front 必须通过签名依赖直接引用主 Service。主机策略中的 `caller_type` 必须与已批准的 Front 类型一致。命中预置 Service 缓存时免下载，每次启动仍须核对完整归档、签名和模型资源。类型白名单不能代替实际调用方身份认证。首启前预留非零 Service UUID，首启配置、签名发布审批、ASP 分配和部署签名均须绑定同一值。授权方仍需通过外部安全流程提供该 Service 的 Realm 凭据，不能直接信任 Agent 可写目录中的文件。旧审批不得复用，现有发行版和调试镜像均不能证明这条路径已通过验收。

`default-v1` 对每次挑战产生一个决策。满足其他必要检查时，适用以下四种组合。[完整策略](loran-verifier.md#default-v1-admission)

| 已认证 CPU TCB | 设备物理归属 | 决策 | 签名警告顺序 |
| --- | --- | --- | --- |
| `UpToDate` | `Verified` | `ALLOW` | 无 |
| `UpToDate` | `Unknown` | `ALLOW` | `GPU_PHYSICAL_BINDING_UNKNOWN` |
| `OutOfDate` | `Verified` | `ALLOW` | `CPU_TCB_OUT_OF_DATE` |
| `OutOfDate` | `Unknown` | `ALLOW` | `CPU_TCB_OUT_OF_DATE`、`GPU_PHYSICAL_BINDING_UNKNOWN` |

签名结果保留已认证的安全公告。缺少必要证据、校验失败、硬件声明相互矛盾、证书撤销或授权过期时拒绝签发有效准入。GPU OCSP 必须返回经核验的有效状态。只有明确批准的特定开发部署才允许缺少其有效期。当前策略适用于获准的公开数据范围，私密提示、私密模型和密钥发放不在该范围内。

## 资源池注册和存储

使用[只读签名配置盘](../images/actrium-os/PROVISIONING.md)授权首启。未提供配置盘时系统保持离线。缺少可用服务数据盘时，只要注册凭据和网络等条件满足，Agent 仍可向 ASP 注册，但只上报零存储和空工作负载配置列表。Broker 保持停止，不能调度服务。临时身份在关机后丢失，下一次冷启动需要新的注册材料。注册本身不授予模型读取权限，也不能证明硬件符合准入条件。

## 镜像和模型

部署需要用户明确批准的可用数据卷。Agent 按服务归档摘要查找本地缓存。缓存未命中时，只有签名配置指定了 ACTR Package 的 HTTPS 来源和可信 CA，且任务、Loran 配置与独立审批的下载地址一致，才可按需拉取。无论归档来自缓存还是下载，都要验证完整包的 SHA-256 和签名。

工作负载使用签名 ZIP64 `.actr` 包。Actrium 对完整归档和 OCI 层解包分别设置 128 GiB 和 256 GiB 的上限。Nahwa 还对代码、模型和运行时分别设置更低的限额。包内包含 OCI 层、工作负载用户空间、模型索引和每份模型资源。启动器校验归档后经 FUSE 从原归档按范围只读提供获准的模型。工作负载自身携带 Python 或其他推理依赖。宿主只提供授权设备和批准的驱动库。[归档和启动契约](rust-migration.md#large-artifacts-and-protected-launch)

发布候选的 QEMU 和磁盘回读验收覆盖明确的预发布范围。原生 CVM 支持和硬件结论由独立原生验收确认。[系统验收](qualification.md#phase-2-actrium-os-migration)

## 从源码到候选镜像

按照[源码构建说明](../README.md#build-from-source)准备固定版本的 Actrium 和 dstack。运行时与操作员工具使用不同的 Cargo target 目录。[`actr confidential` 的证据命令](evidence-cli.md)用于检查格式、验证硬件证据或审计历史签名，不能签发准入授权。

在准备好可信输入与外置密钥的 Linux 构建机上，使用以下命令之一。

```sh
images/actrium-os/actrium-os build --config "$BUILD_CONFIG"
images/actrium-os/actrium-os verify --config "$VERIFY_CONFIG"
```

当前候选镜像未预置注册身份。原生 CVM 验收和二进制再分发审查仍待完成。源码可以独立公开，二进制产物仅供私下开发使用。分发前需另行确认许可和授权。升级时按[整盘更新流程](runtime-update.md)在独立实例上验证新镜像，重新度量并授权。

自有代码采用 [Apache-2.0](../LICENSE)，第三方组件遵循[各自的许可](../THIRD_PARTY.md)。提交前安装[本地检查](../CONTRIBUTING.md)，不要把真实测试输入输出、部署参数或密钥加入版本库。
