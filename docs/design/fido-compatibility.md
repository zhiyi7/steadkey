# FIDO 协议取舍与客户端兼容性

USB 按 [CTAP 2.3](https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html) 对照，标准 BLE 声明支持 CTAP 2.1，并单独列出可用扩展。Windows 缓存和用户验证标志以[项目不变量](invariant.md#fido-认证)为准。区分网站提交的 WebAuthn 选项、平台实际发出的 CTAP 请求和设备签名的结果。

## 兼容性取舍

| 项目 | 实现规则 |
| --- | --- |
| 注册选项 | 可省略 `rk`、`uv`。提供时须为 CBOR 布尔值，类型错误返回 `0x11`，防止把驻留请求静默降为非驻留。请求内建验证 `uv=true` 返回 `0x2B`。 |
| 扩展协商 | 每个入口只处理其声明支持的扩展。USB 另支持 `credBlob`、`largeBlobKey` 和 `minPinLength`。忽略入口未声明支持的扩展。 |
| 凭据数据 | WebAuthn 的 `getCredBlob` 在 CTAP 线上用 `credBlob: true`。无值时签入空字节串，非驻留凭据也可保存。注册只为驻留凭据接受 `largeBlobKey: true`。成功断言按请求和凭据状态返回密钥，遵守凭据保护策略，不单独为 `largeBlobKey` 增加 UV 要求。多凭据逐个计算。 |
| HMAC 与 PRF | 标准入口创建的凭据区分 UV 和非 UV 秘密。凭据缺少对应秘密时省略 HMAC 输出。支持注册时直接求值和注册后通过断言求值。`hmac-secret-mc` 依赖 `hmac-secret: true`，缺少后者返回 `0x14`。不按网站特判。 |
| 能力声明 | Windows 原生 BLE 在同连接缓存有效且设备凭据库已解锁时，`GetInfo` 省略 `clientPin` 并报告 `alwaysUv=false`。其他情况下报告实际 `clientPin` 状态和 `alwaysUv=true`。USB 始终报告 `clientPin`。 |
| 固件版本 | USB 的 `firmwareVersion` 按正式版本三个分量各 10 位递增编码。自定义标签省略该字段。发布时须保证新版本高于旧版本。 |

参考 [Yubico 的注册与断言两步兼容方案](https://developers.yubico.com/Passkeys/Passkey_concepts/Security_key_capabilities/Pseudo-Random_Function_PRF_Support.html)、[Token2 PIN+ 公开 Applet](https://github.com/token2/pin_plus_firmware/blob/main/src/FIDO2Applet.java)、[Chromium 的静默探测](https://github.com/chromium/chromium/blob/main/device/fido/get_assertion_task.cc)和 [Bitwarden 的注册回退逻辑](https://github.com/bitwarden/clients/blob/main/apps/web/src/app/auth/core/services/webauthn-login/webauthn-login-admin.service.ts)。公开实现有版本差异，不能据此推断所有操作系统或设备批次。

## 连接缓存和用户验证

**标准授权、凭据保护和解密正确性优先于减少 PIN 输入。** 连接缓存只允许符合条件的普通断言省略 PIN。用户在场（UP）表示用户确认了操作，用户验证（UV）表示认证器验证了用户身份。设备凭据库已解锁不能单独证明 UV。

### 状态与职责

- [设备 PIN 会话](../../firmware/main/usecase/pin_vault.c)持有访问设备凭据库的临时密钥材料，锁库时清零。
- [连接缓存](../../firmware/main/auth/ctap_grants.h)记录 PIN 验证时间、授权代次和连接状态。缓存只对相应连接有效，不能重新打开已锁定的设备凭据库。
- [CTAP 授权令牌](../../firmware/main/auth/ctap_token.c)用于校验客户端为请求生成的授权证明。令牌的有效期、权限和 RP 范围独立校验，连接缓存不能延长令牌有效期或扩大权限。

### GetAssertion 授权规则

USB 和标准 BLE 共用[断言授权策略](../../firmware/main/auth/fido_access.c)。以设备收到的 CTAP 请求为准。下表适用于通过参数校验的交互式断言，按顺序匹配。

| 条件 | 处理 |
| --- | --- |
| 提供了 `pinUvAuthParam` | 走标准授权流程，校验失败时直接返回相应错误，禁止降级到仅按键认证。 |
| 未提供授权证明，且请求了 `hmac-secret` | 跳过连接缓存，返回 `PIN_REQUIRED`（`0x36`），不输出秘密，不撤销缓存。 |
| 未要求 UV，允许按键确认，非空 `allowList` 中有属于该 RP 且允许免 UV 的匹配凭据，设备策略允许免 UV，凭据库已解锁且同连接缓存有效 | 按键后复查授权与凭据保护条件，成功签名时报告 `UP=1、UV=0`。 |
| 其他请求 | 走标准授权流程。 |

无授权的静默预探测只用于识别允许列表中的凭据。匹配成功时报告 `UP=0、UV=0`，返回不可验证的占位签名，不交付秘密。`up=false` 与 `hmac-secret` 同时出现时返回 `UNSUPPORTED_OPTION`（`0x2B`）。

### PRF 密钥一致性

[WebAuthn PRF](https://www.w3.org/TR/webauthn-3/#prf-extension) 要求使用 UV 对应的秘密。同一凭据和同一盐在 UV 与非 UV 下产生不同结果，签名验证成功不能证明应用能解密。直接使用 CTAP 的客户端也适用上述授权规则。依赖非 UV 秘密加密的数据无法用 UV 秘密解密。

HMAC 例外以断言中是否包含 `hmac-secret` 为准。网站名称、凭据本身支持 HMAC、单独请求 `credBlob` 或 `largeBlobKey` 均不触发此例外。

## 验证优先级

1. 优先验证标准授权、凭据保护、已有凭据登录及解密。协议改动先跑 `host`。改动 PIN 授权、UV、凭据存储、HMAC 或扩展编码时加跑 `bitwarden`，分别检查登录和解密，验证同一凭据、同一盐的 UV 输出在注册和断言时一致。
2. 验证缓存优化。请求 `hmac-secret` 跳过缓存后，符合条件的普通断言应能继续仅按键完成。
3. 单独记录主机、实体 USB／BLE 和实际系统客户端的结果。Windows BLE 客户端验收须观察 `GetInfo` 省略 `clientPin` 后，系统收到 `PIN_REQUIRED` 是否提示输入 PIN 并重试。实机操作须另行授权。禁止记录 PIN、令牌、PRF 输出或密钥。

## Bitwarden 隔离回归

从仓库根目录显式选择，可与主机组一起运行。默认回归不启动 Bitwarden。

```sh
python3 tools/steadkey_regression.py --only bitwarden
python3 tools/steadkey_regression.py --only host,bitwarden
```

需要 Git 工作区、Python、uv、Docker 及预先准备的 ESP-IDF 镜像（`espressif/idf:v6.1.1`）。首次准备依赖、构建浏览器镜像和下载 [Bitwarden Lite](https://bitwarden.com/help/install-and-deploy-lite/) 可能联网。运行时 Vault 使用 Docker 的 `none` 网络，浏览器共享其回环接口，通过自签名 HTTPS 访问 `localhost:8443`。主机 CTAP 容器单独断网。

容器不挂载宿主机工作区。主机夹具按 Git 跟踪的源码列表和指定的测试文件复制工作区内容，剔除文件属主和时间戳。新增固件源文件须纳入 Git 跟踪才能参与回归。浏览器只接收测试脚本，不使用个人浏览器配置。安装标识和账号由测试环境生成，无需外部邮箱或云服务。失败日志不输出网页正文或认证请求。每次新建 SQLite 库，正常退出或测试失败时清理容器，保留镜像缓存。

[run.py](../../tools/regression/bitwarden/run.py) 按镜像摘要固定官方服务和 Web Vault 2026.11.3，[Dockerfile](../../tools/regression/bitwarden/Dockerfile) 固定 Playwright 1.56.1。Chromium 来自 Alpine 软件源，重新构建时版本可能变化，按运行输出确认。升级时核对页面文案及请求参数。

| Web Vault 操作 | 预期 UV 要求 | 指定凭据数 | 预期结果 |
| --- | --- | --- | --- |
| 注册并启用保险库加密 | required | 0 | 注册直接返回 32 字节 PRF |
| 退出后用 Passkey 登录 | required | 0 | 验签、解密并进入保险库 |
| 锁定后用 Passkey 解锁 | preferred | 1 | UV 验证后解锁 |

**对照组**使用 Chromium 自带的虚拟 USB 认证器。**主机组**在 WebAuthn 接口替换平台适配，使用 ES256 驻留凭据、`credProtect=2` 和固件 C 代码的 BLE CTAP 入口。注册、登录和解锁由实际 Web Vault 执行，主机组还验证断言签名。

缓存用例在同连接授权仍有效时先发送不带 PIN 授权的 HMAC 请求，预期收到 `PIN_REQUIRED`（`0x36`）。测试适配器随后为同一次解锁获取 PIN 授权并重试，检查签名、`UP=1、UV=1`、同盐 PRF 一致及实际解锁成功。重试由夹具驱动，测试范围不包括 Windows 原生提示策略、真实蓝牙或实体按键。
