# Yubico 客户端兼容配置说明

[English](yubico-compatibility.md) · [简体中文](yubico-compatibility.zh-CN.md)

> **仅限个人互操作性测试。** 请仅使用你获准使用的 USB 标识。公开发布、分发或商业设备应使用自身获授权的 USB 标识，而非第三方厂商身份。

## 在 Web 管理中设置（推荐）

从 v1.2.2 起，正式固件支持在设备上自定义 USB 身份，不必重新编译或刷写固件。部分桌面客户端（包括 Yubico Authenticator 和 `ykman`）会根据 USB 标识及产品名称识别设备。

1. 快速五击 BOOT，进入管理模式，通过 Web 管理连接设备并输入 PIN 解锁。
2. 在左侧「设备管理」下方打开「USB 身份设置」。正式固件仅显示实际使用的五项字段。
3. 填写你获准使用的 USB 身份配置。每个留空的字段独立继承该固件的编译默认值。
4. 点击「保存 USB 身份」，重新插拔设备（或按 RESET）使新设置生效。

### 五项字段参考与开源测试身份

这两个配置对应同一种完整的 USB 接口组合（OTP、FIDO 和 CCID）。下表中的第三方参考身份仅供个人进行 Yubico 管理软件互操作性测试，参数参考 Yubico 官方公开的 [USB 接口说明](https://docs.yubico.com/yesdk/users-manual/yubikey-reference/transports/overview.html)与[固件版本资料](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-firmware-overview.html)；公开版采用右列开源测试身份。

| Web 设置项 | 个人互操作性测试参考 | SteadKey 开源测试身份 |
| --- | --- | --- |
| VID | `0x1050` | `0x1209` |
| PID | `0x0407` | `0x0003` |
| bcdDevice | `0x0580` | `0x0100` |
| 制造商 | `Yubico` | `SteadKey` |
| 产品名 | `YubiKey OTP+FIDO+CCID` | `SteadKey OTP+FIDO+CCID` |

### 恢复默认或开源测试身份

- 官方社区固件：点击「恢复编译默认值」，再点击「保存 USB 身份」，重新插拔设备，即恢复右列开源测试身份。也可只清空个别字段。
- 使用自定义编译默认值的本地固件：如果要恢复编译时指定的身份，同样清空相应字段并保存；如果要切换到 SteadKey 开源测试身份，则填写上表右列五项并保存，重新插拔设备。

USB 管理模式的标识及设备序列号保持不变，即使桌面客户端无法识别新的身份，仍可五击 BOOT 重新进入管理模式修改设置。修改 USB 身份不需要清空 Vault，也不会改变其中的凭据。恢复设备设置会移除身份覆盖配置。

## 编译时配置（备选）

默认构建使用 [protocol/usb-identity.json](../../protocol/usb-identity.json) 的开源身份。需要设置编译默认值时，可复制该 JSON 到仓库外（例如 `~/.config/steadkey/usb-identity.json`），使用自己的授权标识修改相应字段。其他接口组合与 CCID fixture 的字段仅用于编译阶段，并非日常 Web 设置项。

ESP32-S3 / RP2350 固件构建以及 Python 工具和回归脚本均可读取此环境变量：

```bash
export STEADKEY_USB_IDENTITY_CONFIG="$HOME/.config/steadkey/usb-identity.json"
```

也可在 CMake 构建时显式传入 `-DSTEADKEY_USB_IDENTITY_CONFIG`。未指定时沿用仓库默认配置。运行时保存的有效字段优先于编译默认值。

---

返回：[项目说明（中文）](../../README.zh-CN.md) · [安全说明（中文）](../../SECURITY.zh-CN.md)
