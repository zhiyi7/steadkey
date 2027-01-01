import { t } from "./i18n.js";

const validLimit = (value) => Number.isSafeInteger(value) && value > 0 ? value : null;

// Older firmware reported an advisory Passkey capacity and no TOTP cap.
export function recordLimits(info) {
    const totp = validLimit(info?.get(24));
    return { passkey: totp === null ? null : validLimit(info.get(23)), totp };
}

export function recordCountLabel(count, limit, faults = 0, unavailable = false) {
    const known = Number.isSafeInteger(count) && count >= 0;
    const saved = known ? t(`已存 ${count} 条`, `${count} saved`) : unavailable ? t("暂不可读", "Locked / unreadable") : "—";
    const cap = validLimit(limit);
    return saved + (cap === null ? "" : t(` / 上限 ${cap}`, ` / limit ${cap}`)) +
        (faults ? t(` · ${faults} 条无法读取`, ` · ${faults} unreadable`) : "");
}
