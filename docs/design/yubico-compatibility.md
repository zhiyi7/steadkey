# Yubico Client Compatibility Configuration

[English](yubico-compatibility.md) · [简体中文](yubico-compatibility.zh-CN.md)

> **Personal interoperability testing only.** Use only USB identifiers you are authorized to use. Publicly released, distributed or commercial devices should use their own authorized USB identity, not another vendor's identity.

## Configure in Web Management (Recommended)

Starting with v1.2.2, production firmware supports on-device USB identity settings without rebuilding or reflashing the firmware. Some desktop clients, including Yubico Authenticator and `ykman`, identify devices from their USB identifiers and product names.

1. Press BOOT five times quickly to open management mode. Connect in Web Management and unlock with your PIN.
2. Open USB Identity Settings immediately below Device in the sidebar. Production firmware exposes only the five active identity fields.
3. Enter the USB identity you are authorized to use. Each blank field independently inherits the corresponding firmware build default.
4. Select Save USB identity, then unplug and reconnect the device (or press RESET) to apply the change.

### Five-field reference and SteadKey open-source test identity

Both configurations refer to the full USB interface combination (OTP, FIDO and CCID). The third-party reference is intended solely for personal interoperability testing with Yubico management software, based on Yubico’s publicly available [USB interface documentation](https://docs.yubico.com/yesdk/users-manual/yubikey-reference/transports/overview.html) and [firmware overview](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-firmware-overview.html); public firmware uses the SteadKey open-source test identity in the right column.

| Web setting | Personal interoperability test reference | SteadKey open-source test identity |
| --- | --- | --- |
| VID | `0x1050` | `0x1209` |
| PID | `0x0407` | `0x0003` |
| bcdDevice | `0x0580` | `0x0100` |
| Manufacturer | `Yubico` | `SteadKey` |
| Product name | `YubiKey OTP+FIDO+CCID` | `SteadKey OTP+FIDO+CCID` |

### Restore defaults or the open-source test identity

- Official community firmware: select Restore build defaults, then Save USB identity, and reconnect the device to restore the open-source test identity in the right column. Individual fields can also be cleared.
- Locally built firmware with custom build defaults: clear the relevant fields and save to restore those build defaults. To switch to the SteadKey open-source test identity instead, enter all five values in the right column, save and reconnect.

The management-mode USB identity and device serial remain unchanged. If a desktop client fails to recognize the configured identity, enter management mode with five BOOT presses and revise the settings. Changing USB identity does not require clearing the Vault or change stored credentials. Resetting device settings removes identity overrides.

## Build-time Configuration (Alternative)

Default builds use the open-source identity in [protocol/usb-identity.json](../../protocol/usb-identity.json). To set different build defaults, copy that JSON outside the repository (for example, `~/.config/steadkey/usb-identity.json`) and update the relevant fields using your authorized identifiers. Identity fields for other interface combinations and the CCID fixture are build-time settings only, not normal Web settings.

ESP32-S3 / RP2350 firmware builds and Python tools/regression scripts can read this environment variable:

```bash
export STEADKEY_USB_IDENTITY_CONFIG="$HOME/.config/steadkey/usb-identity.json"
```

Alternatively, pass `-DSTEADKEY_USB_IDENTITY_CONFIG` explicitly at CMake configuration time. When unset, the repository defaults apply. Valid runtime overrides take precedence over build defaults.

---

Back to: [README](../../README.md) · [Security](../../SECURITY.md)
