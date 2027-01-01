// Keep this explicitly serialized v1 record in sync with usecase/usb_identity.c.
export const identityFields = Object.freeze(["vid", "pid", "bcd_device", "manufacturer", "product"]);
const numberCount = 3, fieldBytes = 32, numberOffset = 2, stringOffset = 8;
const allFields = (1 << identityFields.length) - 1;
export const USB_IDENTITY_BYTES = stringOffset + (identityFields.length - numberCount) * fieldBytes;
const hex = value => `0x${value.toString(16).padStart(4, "0").toUpperCase()}`;
const validText = value => typeof value === "string" && value.length >= 1 && value.length <= 31 && !/[^\x20-\x7e]/.test(value);

function parseNumber(value, i) {
    if (typeof value !== "string" || !/^0x[0-9a-f]{1,4}$/i.test(value) || /\s/.test(value)) throw Error(identityFields[i]);
    const number = Number.parseInt(value.slice(2), 16);
    if (i === numberCount - 1 ? !/^[0-9]{1,4}$/.test(value.slice(2)) : number === 0 || number === 0xffff)
        throw Error(identityFields[i]);
    return number;
}

export function decodeIdentity(data) {
    if (!(data instanceof Uint8Array) || data.length !== USB_IDENTITY_BYTES || data[0] !== 1)
        throw Error("USB identity record");
    const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
    const mask = data[1];
    if (mask & ~allFields) throw Error("USB identity mask");
    const out = {};
    for (const [i, field] of identityFields.entries()) {
        const present = Boolean(mask & (1 << i));
        if (i < numberCount) {
            const number = view.getUint16(numberOffset + i * 2, true);
            if (!present) { if (number) throw Error(field); continue; }
            out[field] = hex(number);
            parseNumber(out[field], i);
        } else {
            const start = stringOffset + (i - numberCount) * fieldBytes;
            const fieldData = data.subarray(start, start + fieldBytes);
            if (!present) { if (fieldData.some(byte => byte)) throw Error(field); continue; }
            const end = fieldData.indexOf(0);
            if (end < 1 || fieldData.subarray(end).some(byte => byte)) throw Error(field);
            out[field] = String.fromCharCode(...fieldData.subarray(0, end));
            if (!validText(out[field])) throw Error(field);
        }
    }
    return out;
}

export function encodeIdentity(overrides, defaults) {
    for (const field of Object.keys(overrides)) if (!identityFields.includes(field)) throw Error(field);
    const data = new Uint8Array(USB_IDENTITY_BYTES);
    const view = new DataView(data.buffer);
    const effective = [];
    data[0] = 1;
    let mask = 0;
    for (const [i, field] of identityFields.entries()) {
        const value = overrides[field] || "";
        const chosen = value || defaults[field];
        if (i < numberCount) {
            const number = parseNumber(chosen, i);
            effective.push(number);
            if (value) view.setUint16(numberOffset + i * 2, number, true);
        } else {
            if (!validText(chosen)) throw Error(field);
            if (value) data.set(new TextEncoder().encode(value), stringOffset + (i - numberCount) * fieldBytes);
        }
        if (value) mask |= 1 << i;
    }
    const [vid, pid] = effective;
    if (vid === 0x1209 && pid === 0x0004) throw Error("management identity");
    data[1] = mask;
    return data;
}
