"""Run python-fido2 against the native CTAP entry point without opening a device."""
import argparse
from contextlib import ExitStack
import hmac
import struct
import subprocess
import sys
from types import SimpleNamespace
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec
from fido2 import cbor
from fido2.cose import ES256
from fido2.ctap2 import ClientPin, Config, Ctap2
from fido2.ctap2.pin import PinProtocolV1, PinProtocolV2
from fido2.hid import CAPABILITY, CTAPHID

from ctap_extensions import (ExtensionCases, check_auth, check_info, check_version, device_cases, expect_status,
                             release_number, salt_input)
from steadkey_shared.steadkey_workflow import ROOT, docker_args


class NativeDevice:
    capabilities = CAPABILITY.CBOR

    def __init__(self, process, route):
        self.process, self.route = process, route

    def call(self, command, data, event, on_keepalive):
        if command != CTAPHID.CBOR:
            raise ValueError("Expected CTAP CBOR")
        self.process.stdin.write(struct.pack(">BH", self.route, len(data)) + data)
        self.process.stdin.flush()
        header = self.process.stdout.read(2)
        if len(header) != 2:
            raise EOFError("Native fixture closed before replying")
        size, = struct.unpack(">H", header)
        response = self.process.stdout.read(size)
        if not size or len(response) != size:
            raise EOFError("Incomplete CTAP response")
        return response


class LegacyBlobDevice(NativeDevice):
    """Simulate the old field mismatch at the wire boundary, leaving signatures intact."""
    def call(self, command, data, event, on_keepalive):
        if data[0] == 2:
            args = cbor.decode(data[1:])
            ext = args.get(4, {})
            ext.pop("credBlob", None)
            if ext.pop("getCredBlob", False):
                ext["credBlob"] = True
            data = b"\x02" + cbor.encode(args)
        return super().call(command, data, event, on_keepalive)


class WireTests(unittest.TestCase):
    def usb(self, rp=None):
        return ExtensionCases(Ctap2(NativeDevice(self.process, 0)), "1111", self.enterContext(ExitStack()), rp=rp)

    def test_info(self):
        raw = self.usb().ctap.send_cbor(4)
        check_info(raw, True)
        check_version(raw, 0x40100803)  # 1.2.3

    def test_versions(self):
        # External numeric vectors, including rollover, maximum and builds
        # that must omit firmwareVersion. Never import the build encoder.
        expected = {"0.0.0": 0x40000000, "0.1023.1023": 0x400fffff,
                    "1.0.0": 0x40100000, "1.0.1": 0x40100001, "1023.1023.1023": 0x7fffffff,
                    "dev": None, "1.0.2-rc.1": None, "v1.2.3": None, "01.2.3": None, "1.2.3+local": None}
        self.assertEqual(self.versions.keys(), expected.keys())
        for label, number in expected.items():
            with self.subTest(label=label):
                data = self.versions[label]
                info = cbor.decode(data)
                self.assertEqual(cbor.encode(info), data)
                check_version(info, number)
                self.assertEqual(release_number(label if number else "omit"), number)

    def test_negative_controls(self):
        legacy = ExtensionCases(Ctap2(LegacyBlobDevice(self.process, 0)), "1111", None)
        with self.assertRaisesRegex(AssertionError, "Unexpected flags"):
            legacy.blob(False, b"stored")
        key, _ = legacy.make({"credBlob": b"stored"}, False)
        with self.assertRaisesRegex(AssertionError, "Unexpected flags"):
            legacy.verify(key, *legacy.get(key, {"getCredBlob": True}), {})
        cases = self.usb()
        key, _ = cases.make(None, False)
        # An otherwise valid signed response with the empty bstr omitted.
        with self.assertRaisesRegex(AssertionError, "Unexpected flags"):
            cases.verify(key, *cases.get(key, None), {"credBlob": b""})
        response, challenge = cases.get(key, {"credBlob": True})
        cases.verify(key, response, challenge, {"credBlob": b""})
        with self.assertRaises(InvalidSignature):
            key.public_key.verify(response[2][:-1] + b"\x41x" + challenge, response[3])
        with self.assertRaisesRegex(AssertionError, "firmwareVersion"):
            check_version({14: 0x00050800}, 0x40100803)

    def test_blob(self):
        for rk in (False, True):
            for value in (None, b"", b"\x00\xff", bytes(range(32)), bytes(33)):
                with self.subTest(rk=rk, length=None if value is None else len(value)):
                    self.usb().blob(rk, value)
            with self.subTest(rk=rk, omitted=True):
                self.usb().omissions(rk)
            with self.subTest(rk=rk, implicit=True):
                self.usb().implicit_secret(rk)

    def test_combination(self):
        for rk in (False, True):
            for protocol in (PinProtocolV1(), PinProtocolV2()):
                with self.subTest(rk=rk, protocol=protocol.VERSION):
                    self.usb().combination(rk, protocol)

    def test_continuations(self):
        self.usb().multiple()

    def test_invalid(self):
        self.usb().invalid()

    def test_cache(self):
        self.usb().cache(True)

    def test_known_secrets(self):
        cases = self.usb("vector.invalid")
        cases.token(2)  # Unlock only the native fixture before the restore.
        self.process.stdin.write(b"\xff\x00\x00")
        self.process.stdin.flush()
        # The domain separation labels and UV suffix are SteadKey v1 storage
        # policy. CTAP §12.7 specifies HMAC-SHA-256 per salt and the choice
        # of CredRandom by UV. No expected value comes from another CTAP call.
        scalar = (1).to_bytes(32, "big")
        large = hmac.digest(scalar, b"SteadKey largeBlobKey v1", "sha256")
        salts = bytes(range(64))
        for number, suffix in ((1, b"a"), (2, b"b")):
            public = ec.derive_private_key(number, ec.SECP256R1()).public_key()
            key = SimpleNamespace(credential_id=b"ea0ea4" + suffix * 26, public_key=ES256.from_cryptography_key(public))
            for protocol in (PinProtocolV2(), PinProtocolV1()):
                params, decrypt = salt_input(cases.ctap, protocol, salts)
                request = {"hmac-secret": params, "largeBlobKey": True, "credBlob": True}
                expect_status(0x36, cases.get, key, request, cached=True)
                response, challenge = cases.get(key, request)
                expected = {"credBlob": b""}
                if number == 1:
                    cred_random = hmac.digest(scalar, b"SteadKey CredRandom v1\x01", "sha256")
                    encrypted = cbor.decode(response[2][37:])["hmac-secret"]
                    self.assertEqual(decrypt(encrypted), hmac.digest(cred_random, salts[:32], "sha256") +
                                     hmac.digest(cred_random, salts[32:], "sha256"))
                    expected["hmac-secret"] = encrypted
                # The second credential predates extension support. §12.7
                # omits hmac-secret, while §12.2 still requires the empty bstr.
                # Both restored legacy vectors carry BE=1 and BS=1.
                cases.verify(key, response, challenge, expected, large if number == 1 else None, backed_up=True)

    def test_ble(self):
        ctap = Ctap2(NativeDevice(self.process, 1))
        raw = ctap.send_cbor(4)
        check_info(raw, False)
        self.assertIs(raw[4]["alwaysUv"], True)
        self.assertIs(raw[4]["clientPin"], True)
        device_cases(ctap, "1111", False)

    def test_relay(self):
        ctap = Ctap2(NativeDevice(self.process, 2))
        raw = ctap.send_cbor(4)
        self.assertTrue({2, 14, 15}.isdisjoint(raw))
        self.assertEqual(raw[6], [1])
        cases = ExtensionCases(ctap, "1111", None)
        key, mc = cases.make({"credProtect": 2, "credBlob": b"x", "hmac-secret": True,
                              "hmac-secret-mc": {}, "largeBlobKey": True, "minPinLength": True}, False)
        check_auth(mc[2], cases.rp, {}, 0x45)
        self.assertNotIn(5, mc)
        cases.verify(key, *cases.get(key, {"credBlob": True, "hmac-secret": {}, "largeBlobKey": True}), {})

    def test_minimum(self):
        allowed = self.usb("allowed.invalid")
        Config(allowed.ctap, allowed.protocol, allowed.token(0x20)).set_min_pin_length(rp_ids=[allowed.rp])
        allowed.minimum(4)
        other = self.usb("sub.allowed.invalid")
        _, mc = other.make({"minPinLength": True}, False)
        check_auth(mc[2], other.rp, {}, 0x45)
        Config(other.ctap, other.protocol, other.token(0x20)).set_min_pin_length(rp_ids=[other.rp])
        _, mc = allowed.make({"minPinLength": True}, False)
        check_auth(mc[2], allowed.rp, {}, 0x45)

    def test_status_vectors(self):
        # Exercise each independently, so a missing MC dependency cannot mask
        # the GA errors. All cases use a valid PIN proof and a real credential.
        cases = self.usb()
        key, _ = cases.make(None, False)
        for name, value, status in (("largeBlobKey", False, 0x2c), ("credBlob", 1, 0x11)):
            with self.subTest(name=name):
                expect_status(status, cases.get, key, {name: value})
        params, _ = salt_input(cases.ctap, PinProtocolV1(), bytes(32))
        with self.subTest(name="hmac-secret-mc"):
            expect_status(0x14, cases.make, {"hmac-secret-mc": params})
        with self.subTest(name="hmac-secret"):
            expect_status(0x2b, cases.get, key, {"hmac-secret": params}, probe=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--wire-only", action="store_true")
    args = parser.parse_args()
    docker = docker_args(ROOT)
    docker.insert(2, "-i")
    command = [*docker, "env", "PYTHONPATH=/project/tools", "python", "-B",
               "tools/regression/steadkey_regression_host.py", "--wire-only" if args.wire_only else "--wire"]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
        WireTests.versions = {}
        for line in process.stdout:
            if line == b"CTAP ready\n":
                break
            if line.startswith(b"CTAP version "):
                _, _, label, data = line.decode().split()
                WireTests.versions[label] = bytes.fromhex(data)
                continue
            sys.stdout.buffer.write(line)
        else:
            raise RuntimeError("Native CTAP fixture did not start")
        try:
            ClientPin(Ctap2(NativeDevice(process, 0)), PinProtocolV2()).set_pin("1111")
            WireTests.process = process
            result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(WireTests))
        finally:
            process.stdin.close()
            sys.stdout.buffer.write(process.stdout.read())
        if process.wait() or not result.wasSuccessful():
            raise SystemExit(1)


if __name__ == "__main__":
    main()
