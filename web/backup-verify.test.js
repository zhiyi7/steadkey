import test from "node:test";
import assert from "node:assert/strict";
import { verifyBackupFrame, checkRestoreCapacity } from "./backup-verify.js";

const device = (cap = 512, oath = 256) => new Map([[23, cap], [24, oath]]);
const counts = () => ({ passkeys: 0, totp: 0, pending: 0 });

test("restore admits exactly the target limits and rejects overflow before import", () => {
    const inventory = { passkeys: 512, totp: 256, pending: 0 };
    checkRestoreCapacity(inventory, device());
    assert.throws(() => checkRestoreCapacity(inventory, device(256)), /512.*256/);
    assert.throws(() => checkRestoreCapacity({ ...inventory, totp: 257 }, device()), /257.*256/);
    assert.throws(() => checkRestoreCapacity(inventory, new Map()));
    checkRestoreCapacity(inventory, device(256, null));
});

test("authenticated fragments count once and cannot cross record boundaries", async () => {
    const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    const header = crypto.getRandomValues(new Uint8Array(37));
    let sequence = 0;
    const inventory = counts();
    async function add(kind, flags, corrupt = false) {
        const aad = new Uint8Array(41);
        aad.set(header);
        new DataView(aad.buffer).setUint32(37, ++sequence);
        const iv = header.slice(-12);
        iv[11] ^= sequence;
        const frame = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad },
            key, Uint8Array.of(kind, flags, 0, 42)));
        if (corrupt) frame[0] ^= 1;
        await verifyBackupFrame(key, header, sequence, frame, inventory);
    }
    await add(1, 1);
    await add(1, 0);
    assert.throws(() => checkRestoreCapacity(inventory, device()));
    await assert.rejects(add(2, 2));
    await assert.rejects(add(1, 3));
    await add(1, 2);
    await add(2, 3);
    await add(7, 3);
    await assert.rejects(add(1, 3, true));
    await assert.rejects(add(1, 2));
    assert.deepEqual(inventory, { passkeys: 1, totp: 1, pending: 0 });
});
