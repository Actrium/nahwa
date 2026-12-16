# Actrium OS 构建方案

Actrium OS 0.1.0-rc.1 面向 Linux x86-64，使用 Ubuntu 24.04 LTS 和 mkosi 26 离线组装。预发布镜像文件名为 `actrium-os-0.1.0-rc.1-x86_64.qcow2`。镜像验证范围覆盖磁盘、启动链和隔离 QEMU，原生 CVM 及硬件支持需要单独验收。[英文构建规范](../images/actrium-os/BUILD.md)

## 构建输入和签名

独立审核发行版软件包、离线种子、构建工具、内核和驱动、组件摘要、验证公钥与固件证书。将私密签名材料和预期摘要交给操作员，以外置配置传入。构建阶段使用锁定的输入，组装受保护的 OS 根卷和 Runtime 卷，为 UKI 及发布清单签名。验收时从交付的 QCOW2 独立读回内容。[操作员构建说明](../images/actrium-os/dev/PRERELEASE.md#build-plan)

七项组件摘要覆盖 `actr`、`actr-oci-supervisor`、`syd-oci`、`nahwa-asp-agent`、`nahwa-collector`、`jit-guard` 和 `libseccomp.so.2`。发行版软件包、驱动和其他输入由相应清单单独校验。镜像不包含运维 SSH 公钥、注册邀请、账户密钥或测试数据。

## 独立 Runtime

Nahwa 在独立仓库中组合 Actrium 公开的 Hyper 和协议接口，编译轻量 Runtime。其二进制名为 `actr`，受保护的服务通过 `actr oci managed-relay` 启动中继。Runtime 使用独立版本，签名清单和 dm-verity 完整性材料可独立核验。ASP Agent、Collector 和 Loran 继续单独运行并保留各自的权限边界。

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

发布资产包括 QCOW2、`verification.tar.gz` 和 `SHA256SUMS`。独立核对交付摘要、签名发布清单和 Runtime 清单、UKI、分区和两棵完整性树。QEMU 使用隔离固件变量盘，检查 Secure Boot、完整性根、启动介质以及篡改、缺失和重复输入的拒绝行为。合成检查的输入和输出留在受控环境中。[发布资产与重验](../images/actrium-os/dev/PRERELEASE.md#release-assets)

## 原生 CVM 验收

在单独的原生 CVM 上启动精确的候选镜像，批准新的启动参考值，重新注册 Actor 和设备租约，并验证旧密钥与旧回执失效。复跑 GPU 授权、模型发布、Loran 准入、加密服务、续期撤销、清理和回滚用例。QEMU 模拟启动与用户态依赖检查分别提供各自范围的证据。原生启动和硬件支持取决于该验收。[验收与发布门槛](qualification.md#phase-2-actrium-os-migration)
