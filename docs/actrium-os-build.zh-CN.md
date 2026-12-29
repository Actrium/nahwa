# Actrium OS 构建方案

Actrium OS 0.1.0-alpha.34 面向 Linux x86-64，使用 Ubuntu 24.04 LTS 和 mkosi 26 离线组装。预发布镜像文件名为 `actrium-os-0.1.0-alpha.34-x86_64.qcow2`。镜像验证范围覆盖磁盘、启动链和隔离 QEMU，原生 CVM 及硬件支持需要单独验收。[英文构建规范](../images/actrium-os/BUILD.md)

## 构建输入和签名

GitHub Actions 的 `actrium-os-release` 环境只需配置一个 Secret，即 `OS_RELEASE_KEY_B64`。从未加密的 Ed25519 PKCS#8 私钥 PEM 文件中复制 `-----BEGIN PRIVATE KEY-----` 与 `-----END PRIVATE KEY-----` 之间的 Base64 正文，可保留换行。不要包含首尾标记，也不要再次编码。若之前保存的是整个 PEM 文件的 Base64，请在打新标签前用同一把密钥的正文替换，原有验签公钥保持不变。[英文配置说明](github-release.md#signing-keys)

独立审核发行版软件包、离线种子、构建工具、内核和驱动、组件摘要、验证公钥与固件度量基准。将私密签名材料和预期摘要交给操作员，以外置配置传入。构建阶段使用锁定的输入，组装受保护的 OS 根卷和 Runtime 卷，构建无签名 UKI，将 PE 度量摘要写入签名发布清单。验收时从交付的 QCOW2 独立读回内容。[操作员构建说明](../images/actrium-os/dev/PRERELEASE.md#build-plan)

[九项组件摘要](../images/actrium-os/dev/README.md#prepared-components)覆盖 `actr`、`actr-agent`、`actr-launcher`、`nahwa-provision`、`actr-oci-supervisor`、`syd-oci`、`nahwa-collector`、`jit-guard` 和 `libseccomp.so.2`。使用匹配的 Ubuntu GCC 工具链，检查 ELF 架构、glibc 符号版本和目标系统内的动态库解析。发行版软件包、驱动和其他输入由相应清单单独校验。镜像不包含运维 SSH 公钥、注册邀请、账户密钥或测试数据。

## 内置 Runtime 与权限隔离

Actrium OS Alpha.34 内置的 Runtime 为 `0.1.0-alpha.34`。Runtime 保留单独的签名清单、只读分区和 dm-verity 完整性树。升级受度量的系统组件时必须[重新构建并验收完整 OS 镜像](runtime-update.md)，不在运行中的主机上替换二进制。

`nahwa-runtime` 使用同一套公开 CLI 接口，按职责分别构建三个 `actr`。Agent 用 `actr asp-agent run` 处理注册和调度。Launcher 分别通过 `actr confidential broker` 和 `actr confidential workload` 启动两个独立的特权进程。内置 Runtime 只提供 `actr oci managed-relay` 中继。Collector 在隔离子进程中取证，Loran 在独立的验证服务中作出准入决定。

操作员构建可以启用 `actr confidential` 及以下子命令。

| 用途 | 子命令 |
| --- | --- |
| 审核平台和主机材料 | `profile`、`inventory` |
| 检查当前部署的本地服务包 | `check-spool`，要求 ASP 在线确认当前操作 |
| 回收已停止任务的 GPU | `recover`，要求 ASP 确认原租约和代次 |
| 检查证据和回执 | `evidence inspect`、`evidence verify`、`evidence audit` |

## 构建和重新核验

在 `images/actrium-os` 中运行一键入口。先检查离线输入摘要并独立审核，再开始构建。使用单独配置重新核验已有镜像。[一键构建和重验说明](../images/actrium-os/dev/PRERELEASE.md)

```sh
./actrium-os inspect --config "$BUILD_CONFIG"
./actrium-os build --config "$BUILD_CONFIG"
./actrium-os verify --config "$VERIFY_CONFIG"
```

本地候选产物包括 QCOW2、`verification.tar.gz` 和 `SHA256SUMS`。独立核对签名发布清单、Runtime 清单、UKI、分区和两棵完整性树。构建与重验都执行 11 项基础启动检查。配置元数据协议的构建还会模拟 5 种场景，检查输入缺失、空内容、旧格式、无效邀请和令牌请求被拒绝时的行为。重验不需要签名私钥。合成输入和诊断资料留在受控环境中。二进制再分发前须完成许可审查并取得批准。[候选产物与重验](../images/actrium-os/dev/PRERELEASE.md#release-assets)

## 首启和资源池注册

同一份镜像可以加入不同的 ASP。构建器默认生成 `actrium.fresh-asp-profile/2`，固定工具摘要和网络、资源策略。默认使用单网卡 DHCP 提供的 DNS 和 NTP，资源上限取自来宾系统的可用 CPU 和内存。时钟必须同步。可通过经审核的镜像配置指定 DNS、NTP 和资源上限。镜像不预置任何实例的 ASP 地址、CA、邀请或部署批准。

实例所有者必须信任并保护 User Data 的交付渠道。[启动配置](../images/actrium-os/PROVISIONING.md#supply-instance-metadata)使用 `actrium.fresh-asp-bootstrap/3`，包含 `format`、`asp_url`、`invitation`、`ca_pem` 和可选的 `data_volume`、`capacity`。Agent 先使用 `ca_pem` 验证 ASP 服务端证书链和域名，再提交邀请和证书签名请求。后续控制请求仍沿用该信任根。注册和续签响应返回 `agent_ca_pem`，客户端私钥始终保存在 CVM 内。初次接受或更换 Agent CA 时，系统还会通过 mTLS 向 ASP 确认该证书属于当前资源池。

每次启动可通过 `capacity` 分别指定 `cpu_millis`、`memory_bytes`、`storage_bytes` 的正整数上限。例如 `"capacity": {"cpu_millis": 4000}` 最多上报 4 核，内存和存储自动探测。各项取探测值、镜像上限和实例上限中的最小值。Agent 每次轮询都根据 `/data` 可用空间更新存储容量，清理后可回升至指定上限。单独调整这些上限不会改变资源池身份，也不会创建 cgroup 或文件系统配额。

系统盘第五分区 `actrium-state` 是 1 GiB 的未加密 ext4 文件系统。它保存 Agent 私钥、注册身份和任务记录，需限制对系统盘、快照和备份的访问。没有 User Data 时保持 `unenrolled`。首次注册必须提供邀请，再次启动时可在已保存完整身份的前提下省略邀请。Agent 启动时从来宾内核自动识别 `architecture`，后端固定为 `vm`，只上报 `profiles=["actr.container/1"]`。业务存储不可用时，`storage_bytes` 为 0，不能调度服务。

系统在 Agent 启动前完成 `/data` 挂载和资源探测。指定独立盘时，`data_volume` 必须同时提供 `partition_uuid` 和 `filesystem_uuid`，两者须唯一匹配同一块专用 GPT 盘上的 ext4 分区。省略整个字段时，系统检查原始五分区布局并尝试在剩余空间创建 P6。仅格式化本次新建且经复核的 P6。指定盘不可用时不会切换到系统盘。首次挂载要求空卷，后续启动按本地记录重新核对并保留数据。

Agent 从注册开始上报本地可用容量。ASP 仅确认启动身份和服务归属，服务获批后由系统自动启动 Broker。重启时需先清理旧任务和 GPU 租约，独立核验新启动，批准更高代次的部署。可在批准部署时一并更新启动绑定。[详细流程](../images/actrium-os/PROVISIONING.md#reboot-with-the-same-pool)

## 原生 CVM 验收

在单独的原生 CVM 上启动精确的候选镜像，批准新的启动参考值，重新注册 Actor 和设备租约，并验证旧密钥与旧回执失效。复跑 GPU 授权、模型发布、Loran 准入、加密服务、续期撤销、清理和回滚用例。QEMU 模拟启动与用户态依赖检查分别提供各自范围的证据。原生启动和硬件支持取决于该验收。[验收与发布门槛](qualification.md#phase-2-actrium-os-migration)
