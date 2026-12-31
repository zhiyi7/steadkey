"""Wire contracts shared by the native fixture and opt-in USB and BLE drivers.

FIDO Alliance CTAP 2.3 PS 2026-02-26 §§6.1–6.4, 8, 12.1–3, 12.5, 12.7–8.
https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html
BLE uses CTAP 2.1 PS 2021-06-15 §§12.1, 12.5 plus the advertised 2.3
hmac-secret-mc extension. Keep CBOR keys and status bytes independent of C.
https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html
https://developers.yubico.com/python-fido2/API_Documentation/_modules/fido2/ctap2/extensions.html
CredBlobExtension.get_assertion maps getCredBlob to credBlob. HmacSecretExtension
processes hmac-secret-mc in signed extension data. Direct CBOR bypasses the
client's empty/oversize blob filters. BE/BS, cached PIN, dummy probes, supported
sets, exact limits and optional non-resident blob support are SteadKey policy.
"""
from contextlib import ExitStack
from hashlib import sha256
from secrets import token_bytes, token_hex
import re

from fido2 import cbor
from fido2.ctap import CtapError
from fido2.ctap2 import ClientPin, CredentialManagement
from fido2.ctap2.pin import PinProtocolV1, PinProtocolV2
from fido2.webauthn import AuthenticatorData


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def expect_status(status, call, *args, **kwargs):
    try:
        call(*args, **kwargs)
    except CtapError as exc:
        check(exc.code == status, f"Expected CTAP 0x{status:02x}, got {exc.code}")
    else:
        raise AssertionError(f"Expected CTAP 0x{status:02x}, got success")


def check_info(raw, usb):
    # §6.4 and extension feature detection. The BLE route retains its 2.1 shape.
    expected = {"credProtect", "hmac-secret", "hmac-secret-mc"}
    if usb:
        expected.update({"credBlob", "largeBlobKey", "minPinLength"})
        check([v for v in raw[1] if v != "U2F_V2"] == ["FIDO_2_0", "FIDO_2_1", "FIDO_2_3"] and
              raw[15] == 32 and raw[11] == 1024, "USB limits or version")
        check(raw[4]["largeBlobs"] is True and raw[4]["setMinPINLength"] is True and
              raw[4]["authnrCfg"] is True and type(raw[13]) is int and 4 <= raw[13] <= 63 and
              raw[16] == 4 and raw[4]["pinUvAuthToken"] is True, "USB PIN policy")
    else:
        check(raw[1] == ["FIDO_2_0", "FIDO_2_1"] and set(raw) == {1, 2, 3, 4, 5, 6, 9, 10}
              and not {"largeBlobs", "authnrCfg", "setMinPINLength", "pinUvAuthToken"}.intersection(raw[4]),
              "USB-only GetInfo fields on BLE")
    check(set(raw[2]) == expected and len(raw[2]) == len(expected), "GetInfo extensions")
    check(raw[4]["rk"] is True and raw[6] == [2, 1], "Discoverable credentials and PIN protocols")


def release_number(label):
    if label == "omit":
        return None
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:[.](?:0|[1-9][0-9]*)){2}", label):
        raise ValueError("Expected a canonical X.Y.Z release or 'omit'")
    major, minor, patch = map(int, label.split("."))
    if max(major, minor, patch) > 1023:
        raise ValueError("Release component out of range")
    return 1073741824 + major * 1048576 + minor * 1024 + patch


def check_version(raw, expected):
    # §6.4: optional uint, strictly increasing for released code. Historical
    # 0x00050800 was a compatibility identity, never a SteadKey release number.
    if expected is None:
        check(14 not in raw, "Unversioned build advertised a release")
    else:
        check(type(raw.get(14)) is int and raw[14] == expected and expected > 0x00050800,
              f"Expected firmwareVersion {expected:#x}, received {raw.get(14)!r}")


def check_auth(data, rp, expected, flags):
    auth = AuthenticatorData(data)
    check(auth.rp_id_hash == sha256(rp.encode()).digest(), "RP binding")
    check(auth.flags == flags | (0x80 if expected else 0), f"Unexpected flags {auth.flags:#x} for {list(expected)}")
    # Compare canonical encodings to distinguish true/1, false/0, empty bstr
    # and omission. Check the actual signed tail too, including map ordering.
    tail = cbor.encode(expected) if expected else b""
    offset = 37 + len(auth.credential_data or b"")
    check(data[offset:] == tail and auth.extensions == (expected or None),
          f"Wrong extension output, expected {list(expected)}, got {list(auth.extensions or {})}")
    return auth


def salt_input(ctap, protocol, salts):
    peer, secret = protocol.encapsulate(ctap.client_pin(protocol.VERSION, 2)[1])
    encrypted = protocol.encrypt(secret, salts)
    params = {1: peer, 2: encrypted, 3: protocol.authenticate(secret, encrypted)}
    if protocol.VERSION != 1:  # §12.7 default is protocol 1
        params[4] = protocol.VERSION

    def decrypt(value):
        check(type(value) is bytes and len(value) == len(encrypted), "HMAC ciphertext size/type")
        return protocol.decrypt(secret, value)
    return params, decrypt


class ExtensionCases:
    def __init__(self, ctap, pin, cleanup, keepalive=None, rp=None):
        self.ctap, self.pin, self.cleanup, self.keepalive = ctap, pin, cleanup, keepalive
        self.rp = rp or f"extensions-{token_hex(8)}.invalid"
        self.protocol = PinProtocolV2() if 2 in ctap.info.pin_uv_protocols else PinProtocolV1()

    def token(self, permission):
        return ClientPin(self.ctap, self.protocol).get_pin_token(
            self.pin, permission, self.rp if permission in (1, 2) else None)

    def delete(self, credential):
        CredentialManagement(self.ctap, self.protocol, self.token(4)).delete_cred(credential)

    def make(self, extensions, rk=True):
        challenge = token_bytes(32)
        request = {1: challenge, 2: {"id": self.rp}, 3: {"id": token_bytes(16), "name": "extension-test"},
                   4: [{"type": "public-key", "alg": -7}], 7: {"rk": rk},
                   8: self.protocol.authenticate(self.token(1), challenge), 9: self.protocol.VERSION}
        if extensions is not None:
            request[6] = extensions
        response = self.ctap.send_cbor(1, request, on_keepalive=self.keepalive)
        key = AuthenticatorData(response[2]).credential_data
        if self.cleanup is not None and len(key.credential_id) == 32:
            self.cleanup.callback(self.delete, {"id": key.credential_id, "type": "public-key"})
        # SteadKey resident IDs are 32 bytes. ES256 sealed IDs include a
        # 66-byte envelope and at most 32 bytes of credBlob.
        check(len(key.credential_id) == 32 if rk else 66 <= len(key.credential_id) <= 98,
              "Unexpected credential storage class")
        check(key.public_key[3] == -7 and key.aaguid == self.ctap.info.aaguid, "Credential algorithm/AAGUID")
        check(response[1] == "none" and response[3] == {}, "Unexpected attestation")
        check(set(response) == ({1, 2, 3, 5} if 5 in response else {1, 2, 3}), "Unexpected MC fields")
        return key, response

    def get(self, key, extensions, *, cached=False, probe=False):
        challenge = token_bytes(32)
        request = {1: self.rp, 2: challenge}
        if key is not None:
            request[3] = [{"id": key.credential_id, "type": "public-key"}]
        if extensions is not None:
            request[4] = extensions
        if probe:
            request[5] = {"up": False}
        elif not cached:
            request.update({6: self.protocol.authenticate(self.token(2), challenge), 7: self.protocol.VERSION})
        return self.ctap.send_cbor(2, request, on_keepalive=self.keepalive), challenge

    def verify(self, key, response, challenge, expected, large_key=None, cached=False, *, backed_up=False):
        check(response[1] == {"id": key.credential_id, "type": "public-key"}, "Wrong credential")
        check(set(response) <= {1, 2, 3, 4, 5, 7}, "Unexpected GA fields")
        check((7 in response) == (large_key is not None) and response.get(7) == large_key, "GA largeBlobKey")
        be = 0x08 if len(key.credential_id) == 32 else 0
        check_auth(response[2], self.rp, expected, (0x01 if cached else 0x05) | be | (0x10 if backed_up else 0))
        key.public_key.verify(response[2] + challenge, response[3])

    def blob(self, rk, value):
        # §12.2: getCredBlob is a WebAuthn input only. Direct CTAP can send
        # empty and oversized values which high-level clients may filter out.
        ext = None if value is None else {"credBlob": value}
        key, mc = self.make(ext, rk)
        stored = value is not None and len(value) <= 32
        check_auth(mc[2], self.rp, {} if value is None else {"credBlob": stored}, 0x4d if rk else 0x45)
        check(5 not in mc, "Unsolicited largeBlobKey")
        self.verify(key, *self.get(key, {"credBlob": True}),
                    {"credBlob": value if stored else b""})

    def omissions(self, rk):
        key, mc = self.make({"credBlob": b"private", "credProtect": 2}, rk)
        check_auth(mc[2], self.rp, {"credBlob": True, "credProtect": 2}, 0x4d if rk else 0x45)
        # §6.2 ignores unknown inputs. SteadKey treats false as no request.
        for ext in (None, {"credBlob": False}, {"getCredBlob": True}, {"largeBlobKey": True},
                    {"minPinLength": True, "credProtect": 3, "hmac-secret-mc": {}}):
            self.verify(key, *self.get(key, ext), {})
        self.verify(key, *self.get(key, {"getCredBlob": False, "credBlob": True}), {"credBlob": b"private"})

    def implicit_secret(self, rk):
        # §12.7 SHOULD, adopted by SteadKey for new credentials. Never return
        # unsolicited MC output. The same salt must survive a protocol change.
        key, mc = self.make({"credProtect": 1, "getCredBlob": b"wrong"}, rk)
        check_auth(mc[2], self.rp, {"credProtect": 1}, 0x4d if rk else 0x45)
        check(5 not in mc, "Unsolicited key")
        outputs = []
        for protocol in (PinProtocolV1(), PinProtocolV2()):
            params, decrypt = salt_input(self.ctap, protocol, bytes(range(32)))
            response, challenge = self.get(key, {"hmac-secret": params})
            encrypted = AuthenticatorData(response[2]).extensions["hmac-secret"]
            self.verify(key, response, challenge, {"hmac-secret": encrypted})
            outputs.append(decrypt(encrypted))
        check(outputs[0] == outputs[1] and outputs[0] != bytes(range(32)), "HMAC protocol mismatch")

    def combination(self, rk, protocol, usb=True):
        # §§12.1, 12.3, 12.5, 12.7–8. Swap salt order across MC and GA.
        a, b = bytes(range(32)), bytes(range(32, 64))
        params, decrypt = salt_input(self.ctap, protocol, a + b)
        extensions = {"hmac-secret": True, "hmac-secret-mc": params, "credProtect": 3,
                      "credBlob": a, "minPinLength": True}
        if rk:
            extensions["largeBlobKey"] = True
        key, mc = self.make(extensions, rk)
        encrypted = AuthenticatorData(mc[2]).extensions["hmac-secret-mc"]
        expected = {"hmac-secret": True, "hmac-secret-mc": encrypted, "credProtect": 3}
        if usb:
            expected["credBlob"] = True
        check_auth(mc[2], self.rp, expected, 0x4d if rk else 0x45)
        large = mc.get(5)
        if usb and rk:
            check(type(large) is bytes and len(large) == 32, "MC largeBlobKey")
        else:
            check(5 not in mc, "Unrequested or unsupported MC key")
        original = decrypt(encrypted)
        check(original[:32] != original[32:], "Distinct salts produced the same output")
        expect_status(0x2e, self.get, key, {"credBlob": True}, probe=True)
        expect_status(0x36, self.get, key, None, cached=True)
        self.verify(key, *self.get(key, None), {})
        params, decrypt = salt_input(self.ctap, protocol, b + a)
        response, challenge = self.get(key, {"credBlob": True, "largeBlobKey": True, "hmac-secret": params})
        encrypted = AuthenticatorData(response[2]).extensions["hmac-secret"]
        expected = {"hmac-secret": encrypted}
        if usb:
            expected["credBlob"] = a
        self.verify(key, response, challenge, expected, large)
        check(decrypt(encrypted) == original[32:] + original[:32], "HMAC salt order or credential mismatch")

    def minimum(self, length):
        # §12.5 applies only to an exact authorized rp.id at registration.
        for request, expected in ((True, {"minPinLength": length}), (False, {}), (None, {})):
            ext = {"credProtect": 1}
            if request is not None:
                ext["minPinLength"] = request
            _, mc = self.make(ext, False)
            check_auth(mc[2], self.rp, {"credProtect": 1, **expected}, 0x45)

    def multiple(self):
        # §§6.2–6.3: same request, per-credential outputs, unspecified order.
        keys = {}
        for value in (b"one", None, b""):
            extensions = {"hmac-secret": True}
            if value is not None:
                extensions["largeBlobKey"] = True
                extensions["credBlob"] = value
            key, mc = self.make(extensions)
            expected = {"hmac-secret": True}
            if value is not None:
                expected["credBlob"] = True
                check(type(mc[5]) is bytes and len(mc[5]) == 32, "MC key type/length")
            else:
                check(5 not in mc, "Unsolicited key")
            check_auth(mc[2], self.rp, expected, 0x4d)
            keys[key.credential_id] = key, value or b"", mc.get(5)
        check(len({row[2] for row in keys.values()}) == 3, "Credential-specific keys")
        # §6.8. Full credential management returns the protection policy and
        # key in fields 10/11. Exercise the same IDs as GetNextAssertion.
        manager = CredentialManagement(self.ctap, self.protocol, self.token(4))
        digest = sha256(self.rp.encode()).digest()
        check(sum(rp[4] == digest for rp in manager.enumerate_rps()) == 1, "Unique resident RP")
        rows = manager.enumerate_creds(digest)
        check(len(rows) == 3 and {row[7]["id"] for row in rows} == keys.keys(), "Credential inventory")
        for row in rows:
            registered, _, large = keys[row[7]["id"]]
            check(row[8] == registered.public_key, "Enumeration changed the registered COSE key")
            check(type(row[10]) is int and row[10] == 1 and (11 in row) == (large is not None)
                  and row.get(11) == large,
                  "Stored default protection or key mismatch")
        params, decrypt = salt_input(self.ctap, PinProtocolV2(), bytes(range(32)))
        response, challenge = self.get(None, {"credBlob": True, "largeBlobKey": True, "hmac-secret": params})
        check(response[5] == 3, "Discoverable credential count")
        outputs = {}
        for index in range(3):
            if index:
                response = self.ctap.send_cbor(8)
                check(5 not in response, "Repeated credential count")
            key, value, large = keys[response[1]["id"]]
            encrypted = AuthenticatorData(response[2]).extensions["hmac-secret"]
            self.verify(key, response, challenge, {"credBlob": value, "hmac-secret": encrypted}, large)
            outputs[key.credential_id] = decrypt(encrypted)
        check(len(set(outputs.values())) == 3, "Missing or duplicated assertions")
        expect_status(0x30, self.ctap.send_cbor, 8)
        for key, _, _ in keys.values():
            response, challenge = self.get(key, {"hmac-secret": params})
            encrypted = AuthenticatorData(response[2]).extensions["hmac-secret"]
            self.verify(key, response, challenge, {"hmac-secret": encrypted})
            check(decrypt(encrypted) == outputs[key.credential_id], "Continuation used another credential's secret")
        # A new discovery without extensions must not inherit any prior state.
        response, challenge = self.get(None, None)
        check(response[5] == 3, "Unrequested extension discovery count")
        for index in range(3):
            if index:
                response = self.ctap.send_cbor(8)
                check(5 not in response, "Repeated credential count")
            key, _, _ = keys.pop(response[1]["id"])
            self.verify(key, response, challenge, {})

    def cache(self, usb):
        key, mc = self.make({"credProtect": 2, "largeBlobKey": True, "credBlob": b"x", "hmac-secret": True})
        expected = {"credProtect": 2, "hmac-secret": True}
        if usb:
            expected["credBlob"] = True
            check(type(mc[5]) is bytes and len(mc[5]) == 32, "Expected largeBlobKey")
        else:
            check(5 not in mc, "Unadvertised key")
        check_auth(mc[2], self.rp, expected, 0x4d)
        info = self.ctap.send_cbor(4)
        check(info[4]["alwaysUv"] is False and ("clientPin" in info[4]) == usb, "PIN cache shape")
        request = {"credBlob": True, "largeBlobKey": True}
        probe, _ = self.get(key, request, probe=True)
        check(set(probe) == {1, 2, 3} and probe[1]["id"] == key.credential_id and
              probe[2] == sha256(self.rp.encode()).digest() + bytes(5) and
              probe[3] == bytes.fromhex("3006020100020100"), "Preflight exposed assertion data")
        params, decrypt = salt_input(self.ctap, PinProtocolV1(), bytes(32))
        hmac_request = {**request, "hmac-secret": params}
        expected = {"credBlob": b"x"} if usb else {}
        large = mc[5] if usb else None
        # Bypassing the cache for one request must not revoke it for ordinary assertions.
        expect_status(0x36, self.get, key, hmac_request, cached=True)
        self.verify(key, *self.get(key, request, cached=True), expected, large, cached=True)
        response, challenge = self.get(key, hmac_request)
        encrypted = AuthenticatorData(response[2]).extensions["hmac-secret"]
        self.verify(key, response, challenge, {**expected, "hmac-secret": encrypted}, large)
        check(len(decrypt(encrypted)) == 32, "Expected a verified HMAC output")
        expect_status(0x36, self.get, key, {"hmac-secret": params}, cached=True)
        self.verify(key, *self.get(key, None, cached=True), {}, cached=True)

    def invalid(self, usb=True):
        # Reject malformed options before PIN or touch. CBOR 0/1 are not booleans.
        base = {1: token_bytes(32), 2: {"id": self.rp}, 3: {"id": token_bytes(16)},
                4: [{"type": "public-key", "alg": -7}]}
        for name in ("rk", "uv"):
            for value in (0, 1, "true", b"", [], {}):
                expect_status(0x11, self.ctap.send_cbor, 1, {**base, 7: {name: value}})
        expect_status(0x2b, self.ctap.send_cbor, 1, {**base, 7: {"uv": True}})
        for options in ({}, {"uv": False}, {"rk": True, "uv": False}):
            expect_status(0x36, self.ctap.send_cbor, 1, {**base, 7: options})
        # §8 recommends 0x11 for malformed structures. §12.3 overrides it
        # for largeBlobKey. §12.8 requires 0x14 for missing hmac-secret.
        # Explicit false with MC and out-of-range uint policies are local 0x02.
        params, _ = salt_input(self.ctap, PinProtocolV2(), bytes(32))
        short, _ = salt_input(self.ctap, PinProtocolV2(), bytes(16))
        bad = {**params, 3: bytes(x ^ 255 for x in params[3])}
        usb_make = (
            ({"credBlob": True}, 0x11), ({"credBlob": ""}, 0x11),
            ({"largeBlobKey": False}, 0x2c), ({"largeBlobKey": 1}, 0x2c), ({"minPinLength": 1}, 0x11),
        ) if usb else ()
        for ext, status in (
            *usb_make, ({"credProtect": True}, 0x11),
            ({"credProtect": 0}, 2), ({"credProtect": 4}, 2),
            ({"hmac-secret": {}}, 0x11),
            ({"hmac-secret-mc": params}, 0x14), ({"hmac-secret": False, "hmac-secret-mc": params}, 2),
            ({"hmac-secret": True, "hmac-secret-mc": True}, 0x11),
            ({"hmac-secret": True, "hmac-secret-mc": bad}, 0x33),
            ({"hmac-secret": True, "hmac-secret-mc": short}, 2),
            ({"hmac-secret": True, "hmac-secret-mc": {**params, 4: "2"}}, 0x11),
        ):
            expect_status(status, self.make, ext)
        if usb:
            expect_status(0x2c, self.make, {"largeBlobKey": True}, False)
        key, _ = self.make({"hmac-secret": True}, False)
        usb_get = (
            ({"credBlob": b""}, 0x11), ({"credBlob": 1}, 0x11), ({"credBlob": "true"}, 0x11),
            ({"largeBlobKey": False}, 0x2c), ({"largeBlobKey": 1}, 0x2c),
        ) if usb else ()
        for ext, status in (
            *usb_get, ({"hmac-secret": True}, 0x11), ({"hmac-secret": {}}, 0x11),
            ({"hmac-secret": bad}, 0x33), ({"hmac-secret": short}, 2),
            ({"hmac-secret": {**short, 3: bytes(32)}}, 0x33),
            ({"hmac-secret": {**params, 4: 3}}, 2), ({"hmac-secret": {**params, 3: False}}, 0x11),
            ({"hmac-secret": {**params, 2: 0}}, 0x11), ({"hmac-secret": {**params, 1: False}}, 0x11),
        ):
            expect_status(status, self.get, key, ext)
        expect_status(0x2b, self.get, key, {"hmac-secret": params}, probe=True)


def device_cases(ctap, pin, usb, keepalive=None, minimum_rp=None):
    # Separate random RPs isolate discovery. Keep at most one case's resident
    # credentials at a time. Never change PIN policy or clear other records.
    raw = ctap.send_cbor(4)
    check_info(raw, usb)
    check(raw[4].get("clientPin") is True, "Use a fresh connection with the test PIN set")

    def run_case(method, *args):
        with ExitStack() as cleanup:
            method(ExtensionCases(ctap, pin, cleanup, keepalive), *args)

    for rk in (False, True):
        for protocol in (PinProtocolV1(), PinProtocolV2()):
            run_case(ExtensionCases.combination, rk, protocol, usb)
        run_case(ExtensionCases.implicit_secret, rk)
        if usb:
            for value in (None, b"", b"\x00\xff", bytes(range(32)), bytes(33)):
                run_case(ExtensionCases.blob, rk, value)
            run_case(ExtensionCases.omissions, rk)
    run_case(ExtensionCases.cache, usb)
    run_case(ExtensionCases.invalid, usb)
    if usb:
        run_case(ExtensionCases.multiple)
        if minimum_rp:
            ExtensionCases(ctap, pin, None, keepalive, minimum_rp).minimum(raw[13])
            other = ExtensionCases(ctap, pin, None, keepalive, "sub." + minimum_rp)
            _, mc = other.make({"minPinLength": True}, False)
            check_auth(mc[2], other.rp, {}, 0x45)
