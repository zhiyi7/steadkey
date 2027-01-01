import test from "node:test";
import assert from "node:assert/strict";
import { decodeIdentity, encodeIdentity, identityFields, USB_IDENTITY_BYTES } from "./usb-identity.js";

const defaults = Object.fromEntries(identityFields.map((field, index) => [field,
    ["0x1209", "0x0001", "0x0002", "0x0003", "0x0100"][index] ?? `Test ${index}`]));

test("partial overrides preserve independently compiled defaults", () => {
    const overrides = { manufacturer: "Board Test", bcd_device: "0x0201" };
    const wire = encodeIdentity(overrides, defaults);
    assert.equal(wire.length, USB_IDENTITY_BYTES);
    assert.deepEqual(decodeIdentity(wire), { bcd_device: "0x0201", manufacturer: "Board Test" });
    assert.deepEqual(decodeIdentity(encodeIdentity({}, defaults)), {});
    assert.deepEqual(decodeIdentity(encodeIdentity(defaults, defaults)), defaults);
});

test("rejects invalid or conflicting numeric fields and malformed strings", () => {
    for (const overrides of [{ vid: "0x0000" }, { vid: "0xFFFF" }, { vid: "0x12345" },
        { pid_fido: "0x0004" }, { pid_fido_ccid: "0x0003" }, { bcd_device: "0x01A0" },
        { manufacturer: "x".repeat(32) }, { product_fido: "\n" }, { product_fido: "Test\n" }, { vid: "0x1209\n" }, { product_fido: "\u00e9" }])
        assert.throws(() => encodeIdentity(overrides, defaults));
    const corrupt = encodeIdentity({ manufacturer: "Test" }, defaults);
    corrupt[13] = 0x7f;
    assert.throws(() => decodeIdentity(corrupt));
    assert.throws(() => decodeIdentity(new Uint8Array(USB_IDENTITY_BYTES)));
});
