# Nahwa 简体中文概览

[English README](../README.md) · [构建说明](../README.md#build-from-source) · [Actrium OS](../images/actrium-os/README.md)

Nahwa 负责受保护的 OCI 启动、硬件取证和设备租约约束。Actrium 提供签名包、OCI IPC、调度和 Realm 身份等通用接口。Loran Verifier 根据当前部署、租约、身份和证据作出准入决定。首个硬件配置面向 Linux x86-64、TDX 和一张独占的 NVIDIA H20 机密计算加速卡。[架构与依赖](architecture.md)

当前源码沿用 Realm Profile 原有格式，每个受保护 Service 独立审批，目标可以是非主包。浏览器独立运行 Front，CVM 无需在线调用方即可完成运行时准入。升级时须重新签发 [v5 审批及 v4 部署授权](serving-sessions.md)。

## 实施顺序

1. 在获准的 Linux CVM 上验收签名 OCI、远程证明和加密服务。验证 ASP 分配、启动器隔离、真实 Actor 持钥证明、无调用方时的服务就绪、调用方认证、模型读取、推理、续期、撤销和清理。[第一阶段](qualification.md#phase-1-end-to-end-remote-attestation)
2. 使用 Ubuntu 24.04 和 mkosi 26 构建 Actrium OS 0.1.0-alpha.34。读回签名镜像并完成隔离启动验证，再在独立原生 CVM 上重新注册、批准新的度量基线和复跑验收。[第二阶段](qualification.md#phase-2-actrium-os-migration) · [中文构建方案](actrium-os-build.zh-CN.md)

能力验收可以在本地生成合成输入。测试数据、输出和验收记录保留在受控环境中。[验收方法](qualification.md)

## 运行组件和权限

| 组件 | 职责 |
| --- | --- |
| `nahwa-provision` | 验证启动配置，在注册 Agent 前挂载本地业务存储并探测资源，确认启动身份后启动 Broker |
| ASP Agent | 通过 `actr asp-agent run` 注册资源池、接收认证部署并获取签名服务包 |
| 可信启动器 | 分别用 `actr confidential broker` 和 `actr confidential workload` 处理特权请求和进程生命周期，核对租约与签名，启动 rootless Syd OCI、隔离设备并回收资源 |
| Nahwa Collector | 在受限子进程中采集经挑战绑定的 CPU 和加速卡证据 |
| Loran Verifier 和 Nahwa Appraiser | Loran 注入 Rust Appraiser 获取经验证的硬件事实，由 Verifier 作最终准入决定 |
| 轻量 `actr` Runtime | 由 Nahwa 在独立仓库中组合 Actrium 公开的 Hyper 和协议接口编译，使用 `actr oci managed-relay` 提供中继 |
| 操作员工具 | 可选构建功能启用 `actr confidential`，提供受限的审批、检查、恢复和证据诊断 |

内置 Runtime 保留单独签名、度量和只读分区，与 Agent、Launcher 一起随完整 OS 镜像升级。各角色使用同一套公开 CLI 接口，分别构建并在不同权限下运行。Actrium 可独立构建，无需引入 Nahwa。[公开接口](loran-verifier.md#public-integration-points)

## 运行时准入与调用授权

启动器通过 `runtime-admission` 授权只读模型视图。经过度量和验证的 Service Hyper 属于可信计算基。调用双方使用标准加密 RPC 通道，分别向 Verifier 请求有效期不超过 5 秒的签名授权。授权绑定本次调用、双方身份、握手摘要、连接代次、运行实例、签名部署和 GPU 租约。旧授权在到期、撤销或连接替换后失效。

[审批与调用协议](serving-sessions.md) 通过 `actrium/asp-direct-deployment/2` 绑定启动身份、发行信息和部署，准入回执使用 `actrium/compute-ticket/2`。目标 Service 必须在签名 App Profile 中声明 `measured_rpc=true` 并使用可信 Verifier。核对 Service ID、完整 Profile 摘要与序列号、依赖锁和资源池。命中本地归档后仍须验签，验证模型和运行环境。旧版 Guest 需要重新构建和签名，浏览器无需分发单独的业务会话凭据。

`default-v1` 对每次挑战产生一个决策。满足其他必要检查时，适用以下四种组合。[完整策略](loran-verifier.md#default-v1-admission)

| 已认证 CPU TCB | 设备物理归属 | 决策 | 签名警告顺序 |
| --- | --- | --- | --- |
| `UpToDate` | `Verified` | `ALLOW` | 无 |
| `UpToDate` | `Unknown` | `ALLOW` | 无 |
| `OutOfDate` | `Verified` | `ALLOW` | 无 |
| `OutOfDate` | `Unknown` | `ALLOW` | 无 |

签名结果保留已认证的 CPU TCB 状态和安全公告。策略对 `UpToDate` 和 `OutOfDate` 应用相同的准入规则。未知的设备物理归属仍作为签名观测保留。缺少必要证据、校验失败、硬件声明相互矛盾、证书撤销或授权过期时拒绝签发有效准入。GPU OCSP 必须返回经核验的有效状态。只有明确批准的特定开发部署才允许缺少其有效期。当前策略适用于获准的公开数据范围，私密提示、私密模型和密钥发放不在该范围内。

## 资源池注册和存储

[Fresh ASP](../images/actrium-os/PROVISIONING.md) 是唯一的初始化路径。同一镜像可加入不同 ASP。可信 User Data 提供 ASP 地址、服务端 CA 公共证书和一次性邀请。Agent 验证 HTTPS 证书链和域名后提交注册，ASP 返回客户端证书和签发它的 Agent CA 公共证书。没有输入时系统保持离线，旧配置盘和旧授权会被拒绝。Agent 在系统盘独立的未加密 ext4 分区 `actrium-state` 中保留身份和日志。Agent 自动识别来宾架构，后端固定为 `vm`，只支持 `actr.container/1`。系统在 Agent 启动前挂载 `/data`，通过双 UUID 选择独立盘，未指定时使用系统盘剩余空间。Agent 注册时上报实测容量，没有可用存储时上报零。ASP 确认启动身份和服务归属后，系统自动启动 Broker。冷启动可在旧任务和 GPU 租约清理完成后，由 ASP 管理员重新授权同一资源池。

## 镜像和模型

部署要求 ASP 在线确认本次启动身份、服务、操作和修订号。Agent 按摘要查找服务包。当前注册流程不配置下载源，缓存缺失且没有独立可信来源时会拒绝启动。启动器仍会校验包签名、依赖和主机清单，模型读取另需 Loran 准入。

工作负载使用签名 ZIP64 `.actr` 包。Actrium 对完整归档和 OCI 层解包分别设置 128 GiB 和 256 GiB 的上限。Nahwa 还对代码、模型和运行时分别设置更低的限额。包内包含 OCI 层、工作负载用户空间、模型索引和每份模型资源。启动器校验归档后经 FUSE 从原归档按范围只读提供获准的模型。工作负载自身携带 Python 或其他推理依赖。宿主只提供授权设备和批准的驱动库。[归档和启动契约](rust-migration.md#large-artifacts-and-protected-launch)

发布候选的 QEMU 和磁盘回读验收覆盖明确的预发布范围。原生 CVM 支持和硬件结论由独立原生验收确认。[系统验收](qualification.md#phase-2-actrium-os-migration)

## 从源码到候选镜像

按照[源码构建说明](../README.md#build-from-source)获取主工作区和 Collector 各自锁定的依赖。Collector 所需的六个 dstack 库已随仓库提供，详见[来源说明](../third_party/dstack/README.md)。运行时与操作员工具使用不同的 Cargo target 目录。[`actr confidential` 的证据命令](evidence-cli.md)用于检查格式、验证硬件证据或审计历史签名，不能签发准入授权。

在准备好可信输入与外置密钥的 Linux 构建机上，使用以下命令之一。

```sh
images/actrium-os/actrium-os build --config "$BUILD_CONFIG"
images/actrium-os/actrium-os verify --config "$VERIFY_CONFIG"
```

当前候选镜像未预置注册身份。原生 CVM 验收和二进制再分发审查仍待完成。源码可以独立公开，二进制产物仅供私下开发使用。分发前需另行确认许可和授权。升级时按[整盘更新流程](runtime-update.md)在独立实例上验证新镜像，重新度量并授权。

自有代码采用 [Apache-2.0](../LICENSE)，第三方组件遵循[各自的许可](../THIRD_PARTY.md)。提交前安装[本地检查](../CONTRIBUTING.md)，不要把真实测试输入输出、部署参数或密钥加入版本库。
