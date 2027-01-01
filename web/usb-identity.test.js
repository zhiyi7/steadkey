import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { decodeIdentity, encodeIdentity, identityFields, USB_IDENTITY_BYTES } from "./usb-identity.js";

const defaults = { vid: "0x1209", pid: "0x0003", bcd_device: "0x0100", manufacturer: "Test", product: "Test Composite" };

test("partial overrides preserve independently compiled defaults", () => {
    const overrides = { manufacturer: "Board Test", bcd_device: "0x0201" };
    const wire = encodeIdentity(overrides, defaults);
    assert.equal(wire.length, USB_IDENTITY_BYTES);
    assert.equal(wire.length, 72);
    assert.deepEqual(decodeIdentity(wire), { bcd_device: "0x0201", manufacturer: "Board Test" });
    assert.deepEqual(decodeIdentity(encodeIdentity({}, defaults)), {});
    assert.deepEqual(decodeIdentity(encodeIdentity(defaults, defaults)), defaults);
    assert.equal(encodeIdentity(defaults, defaults)[1], 31);
});

test("rejects invalid or reserved identity fields and malformed strings", () => {
    for (const overrides of [{ vid: "0x0000" }, { vid: "0xFFFF" }, { vid: "0x12345" },
        { pid: "0x0004" }, { bcd_device: "0x01A0" }, { manufacturer: "x".repeat(32) },
        { product: "\n" }, { product: "Test\n" }, { vid: "0x1209\n" }, { product: "\u00e9" }])
        assert.throws(() => encodeIdentity(overrides, defaults));
    const corrupt = encodeIdentity({ manufacturer: "Test" }, defaults);
    corrupt[8] = 0x7f;
    assert.throws(() => decodeIdentity(corrupt));
    assert.throws(() => decodeIdentity(new Uint8Array(USB_IDENTITY_BYTES)));
});

test("USB identity exposes exactly five active fields and rejects obsolete profile overrides", () => {
    for (const field of ["pid_fido", "pid_fido_ccid", "product_fido", "product_fido_ccid", "ccid_fixture_name"])
        assert.throws(() => encodeIdentity({ [field]: "Test" }, defaults));
    assert.doesNotThrow(() => encodeIdentity({ pid: "0x0001" }, defaults));
    const extra = encodeIdentity({}, defaults);
    extra[1] = 1 << 5;
    assert.throws(() => decodeIdentity(extra));
    extra[1] = 0;
    extra[40] = 65;
    assert.throws(() => decodeIdentity(extra));
    assert.throws(() => decodeIdentity(new Uint8Array(173)));
});

test("USB identity is an initially hidden sidebar item immediately after Device, with a separate panel", () => {
    const html = readFileSync(new URL("./index.html", import.meta.url), "utf8");
    assert.match(html, /href="#device-settings"[^\n]*<\/a>\s*<a id="usb-identity-nav" href="#usb-identity-settings" hidden>/);
    const devicePanel = html.match(/<section id="device-settings"[\s\S]*?<\/section>/)?.[0];
    const usbPanel = html.match(/<section id="usb-identity-settings"[\s\S]*?<\/section>/)?.[0];
    assert.ok(devicePanel && usbPanel);
    assert.doesNotMatch(devicePanel, /id="usb-identity-card"/);
    assert.match(usbPanel, /id="usb-identity-card" hidden/);
    const names = Array.from(usbPanel.matchAll(/<input name="([^"]+)"/g), match => match[1]);
    assert.deepEqual(names.sort(), [...identityFields].sort());
});
