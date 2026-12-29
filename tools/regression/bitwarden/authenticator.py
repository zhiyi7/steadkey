"""Translate the fixture WebAuthn requests to the native SteadKey BLE endpoint."""
from base64 import urlsafe_b64decode, urlsafe_b64encode
from hashlib import sha256
import json

from fido2 import cbor
from fido2.ctap2 import Ctap2, ClientPin
from fido2.ctap2.pin import PinProtocolV2
from fido2.webauthn import AuthenticatorData

from ctap_wire_host import NativeDevice
from ctap_extensions import check, expect_status, salt_input


def encode(value):
    return urlsafe_b64encode(value).decode().rstrip("=")


def decode(value):
    return urlsafe_b64decode(value + "==")


class Authenticator:
    def __init__(self, process):
        self.ctap = Ctap2(NativeDevice(process, 1))
        self.protocol = PinProtocolV2()
        self.pin = ClientPin(self.ctap, self.protocol)
        self.pin.set_pin("1111")
        self.key = None
        self.outputs = {}

    def respond(self, request):
        create = request["method"] == "create"
        cached = request["cached"]
        rp = request["rp"]
        check(rp == "localhost", "Only the isolated vault is supported")
        client = json.dumps({"type": "webauthn." + request["method"], "origin": "https://localhost:8443",
                             "challenge": request["challenge"], "crossOrigin": False},
                            separators=(",", ":")).encode()
        digest = sha256(client).digest()
        salt = sha256(b"WebAuthn PRF\0" + decode(request["salt"])).digest()
        params, decrypt = salt_input(self.ctap, self.protocol, salt)
        if cached:
            check(not create and request["uv"] == "preferred" and request["allow"] == [encode(self.key.credential_id)],
                  "Cache scenario requires an explicit credential and preferred UV")
            options = self.ctap.send_cbor(4)[4]
            check("clientPin" not in options and not options["alwaysUv"], "BLE PIN cache not active")
            check(salt in self.outputs, "Expected the same PRF salt as the previous unlock")
            # Simulate a platform trying the active link grant before requesting a PIN.
            # Only the fixture drives this retry. Windows chooses its own retry policy.
            expect_status(0x36, self.ctap.send_cbor, 2, {
                1: rp, 2: digest, 3: [{"type": "public-key", "id": self.key.credential_id}],
                4: {"hmac-secret": params}})
        token = self.pin.get_pin_token("1111", 1 if create else 2, rp)
        proof = self.protocol.authenticate(token, digest)
        if create:
            check(-7 in request["algorithms"], "ES256 not offered")
            user = {"id": decode(request["user"]), "name": "SteadKey"}
            response = self.ctap.send_cbor(1, {
                1: digest, 2: {"id": rp}, 3: user, 4: [{"type": "public-key", "alg": -7}],
                6: {"hmac-secret": True, "hmac-secret-mc": params, "credProtect": 2},
                7: {"rk": True}, 8: proof, 9: self.protocol.VERSION})
            auth = AuthenticatorData(response[2])
            self.key = auth.credential_data
            result = {"attestationObject": encode(cbor.encode({
                "fmt": response[1], "authData": response[2], "attStmt": response[3]}))}
        else:
            args = {1: rp, 2: digest, 4: {"hmac-secret": params}, 6: proof, 7: self.protocol.VERSION}
            if request["allow"]:
                args[3] = [{"type": "public-key", "id": decode(cid)} for cid in request["allow"]]
            response = self.ctap.send_cbor(2, args)
            auth = AuthenticatorData(response[2])
            check(response[1]["id"] == self.key.credential_id, "Wrong credential")
            self.key.public_key.verify(bytes(auth) + digest, response[3])
            result = {"authenticatorData": encode(auth), "signature": encode(response[3]),
                      "userHandle": encode(response[4]["id"]) if 4 in response else None}
        check(auth.rp_id_hash == sha256(rp.encode()).digest() and auth.flags & 5 == 5,
              "Wrong RP or UP/UV flags")
        value = decrypt(auth.extensions["hmac-secret-mc" if create else "hmac-secret"])
        check(self.outputs.setdefault(salt, value) == value, "PRF changed for the same salt")
        return {"id": encode(self.key.credential_id), "response": {**result, "clientDataJSON": encode(client)},
                "prf": encode(value)}
