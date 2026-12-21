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
| 审批和检查部署 | `approve`、`sign-deployment`、`check-spool` |
| 执行受控恢复 | `recover` |
| 检查证据和回执 | `evidence inspect`、`evidence verify`、`evidence audit` |

## 构建和重新核验

在 `images/actrium-os` 中运行一键入口。先检查离线输入摘要并独立审核，再开始构建。使用单独配置重新核验已有镜像。[一键构建和重验说明](../images/actrium-os/dev/PRERELEASE.md)

```sh
./actrium-os inspect --config "$BUILD_CONFIG"
./actrium-os build --config "$BUILD_CONFIG"
./actrium-os verify --config "$VERIFY_CONFIG"
```

本地候选产物包括 QCOW2、`verification.tar.gz` 和 `SHA256SUMS`。独立核对交付摘要、签名发布清单和 Runtime 清单、UKI、分区和两棵完整性树。构建与重验都执行 11 次 QEMU 基础启动检查。构建阶段另用临时合成材料执行 11 个首启场景，共 12 次启动，覆盖同卷重启、存储不可用和授权无效。重验不需要签名私钥。合成输入、输出和诊断资料留在受控环境中。二进制仅供私下开发使用，再分发前须完成许可审查并取得批准。[候选产物与重验](../images/actrium-os/dev/PRERELEASE.md#release-assets)

## 首启和资源池注册

镜像没有交互式控制台登录和 SSH 服务。没有配置盘时，系统离线启动。按[签名配置盘说明](../images/actrium-os/PROVISIONING.md)准备独立的只读 GPT 配置盘。发布方委托操作员为指定 OS 根摘要、服务、模式和有效期签名，操作员再签署配置。使用 `prepare` 离线准备，使用 `enroll` 按授权接入网络、同步时间并向 ASP 注册。配置盘可能包含明文一次性邀请，必须保密。

服务数据盘可选。`volume` 可以省略或为 null。未挂盘、分区未初始化、存在无关数据、标识不匹配或容量不足时，保留原盘内容。凭据有效时，Agent 在 `/run/actrium/registration` 中使用临时状态完成注册，上报 `storage_bytes=0`、`profiles=[]`。此时不启动 Broker，不能调度工作负载，冷启动后需要新的一次性凭据。

部署需要用户批准的专用 GPT 数据盘、单一 ext4 分区、匹配的双 UUID、足够空间和通过验证的硬件。完整服务包可以提前放入缓存，也可由 Agent 从签名配置指定的 ACTR Package 源按需拉取。缓存命中仍须重验完整归档 SHA-256 和签名。切换配置盘或数据盘前应停止新任务、撤销授权、确认资源回收并正常关闭独立验收实例，保留原有实例和文件。

## 原生 CVM 验收

在单独的原生 CVM 上启动精确的候选镜像，批准新的启动参考值，重新注册 Actor 和设备租约，并验证旧密钥与旧回执失效。复跑 GPU 授权、模型发布、Loran 准入、加密服务、续期撤销、清理和回滚用例。QEMU 模拟启动与用户态依赖检查分别提供各自范围的证据。原生启动和硬件支持取决于该验收。[验收与发布门槛](qualification.md#phase-2-actrium-os-migration)
