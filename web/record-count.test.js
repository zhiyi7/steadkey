import test from "node:test";
import assert from "node:assert/strict";
import { recordCountLabel, recordLimits } from "./record-count.js";
import { getLocale, setLocale } from "./i18n.js";

test("uses reported logical limits, never invents limits for older or unknown boards", () => {
    assert.deepEqual(recordLimits(null), { passkey: null, totp: null });
    assert.deepEqual(recordLimits(new Map([[23, 200], [24, null]])), { passkey: null, totp: null });
    assert.deepEqual(recordLimits(new Map([[23, 256], [24, 256]])), { passkey: 256, totp: 256 });
    assert.deepEqual(recordLimits(new Map([[23, 512], [24, 256]])), { passkey: 512, totp: 256 });
});

test("shows count, limit and unreadable records independently in both languages", () => {
    const previous = getLocale();
    try {
        setLocale("zh");
        assert.equal(recordCountLabel(20, 256), "已存 20 条 / 上限 256");
        assert.equal(recordCountLabel(0, 512), "已存 0 条 / 上限 512");
        assert.equal(recordCountLabel(3, 256, 1), "已存 3 条 / 上限 256 · 1 条无法读取");
        assert.equal(recordCountLabel(null, 256, 0, true), "暂不可读 / 上限 256");
        assert.equal(recordCountLabel(3, null), "已存 3 条");
        setLocale("en");
        assert.equal(recordCountLabel(20, 256), "20 saved / limit 256");
        assert.equal(recordCountLabel(null, null), "—");
        assert.equal(recordCountLabel(null, 256, 0, true), "Locked / unreadable / limit 256");
    } finally { setLocale(previous); }
});
