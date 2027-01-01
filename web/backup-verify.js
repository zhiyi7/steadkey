import { t } from "./i18n.js";

const FIRST = 1, LAST = 2;
const PASSKEY = 1, OATH = 2;

// Authenticate each frame once. Only the record boundary and kind leave this function.
export async function verifyBackupFrame(key, header, sequence, frame, inventory) {
    const aad = new Uint8Array(header.length + 4);
    aad.set(header);
    new DataView(aad.buffer).setUint32(header.length, sequence);
    const iv = header.slice(-12);
    for (let index = 0; index < 4; index++) iv[8 + index] ^= aad[header.length + index];
    const plain = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: aad }, key, frame));
    try {
        if (!inventory) return;
        const [kind, flags, reserved] = plain;
        if (plain.length <= 3 || !kind || reserved || (flags & ~(FIRST | LAST)) ||
            ((flags & FIRST) ? inventory.pending : inventory.pending !== kind)) {
            throw Error(t("备份记录分段无效，尚未写入设备", "Invalid backup record fragments. Nothing was written."));
        }
        inventory.pending = flags & LAST ? 0 : kind;
        if (flags & FIRST) {
            if (kind === PASSKEY) inventory.passkeys++;
            if (kind === OATH) inventory.totp++;
        }
    } finally {
        plain.fill(0);
    }
}

export function checkRestoreCapacity(inventory, info) {
    if (inventory.pending) throw Error(t("备份记录不完整，尚未写入设备", "Incomplete backup record. Nothing was written."));
    // Older firmware reports null for TOTP and only an advisory passkey count.
    if (info.get(24) === null) return;
    for (const [label, count, limit] of [
        [t("通行密钥", "Passkeys"), inventory.passkeys, info.get(23)],
        [t("验证码", "TOTP"), inventory.totp, info.get(24)],
    ]) {
        if (!Number.isSafeInteger(limit) || limit <= 0)
            throw Error(t("无法确认目标设备容量，尚未写入设备", "Could not verify device capacity. Nothing was written."));
        if (count > limit) throw Error(t(
            `备份中的${label}有 ${count} 条，目标设备最多支持 ${limit} 条。尚未写入设备。`,
            `${label} in backup: ${count}. Device limit: ${limit}. Nothing was written.`
        ));
    }
}
