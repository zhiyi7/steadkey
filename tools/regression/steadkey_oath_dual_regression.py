#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = ["bleak>=1,<3", "cbor2>=5,<7", "cryptography>=44,<49", "pyserial>=3.5,<4", "pyusb>=1,<2", "pyscard>=2,<3", "yubikey-manager>=5,<6"]
# ///
"""Cross-check the real Web management protocol and Yubikit/PCSC on one paired S3.

Requires an existing OATH access password. The normal run changes only a
randomly named test account. The explicit damaged fixture case removes and reinstates
the test password on a disposable device.
"""

import argparse
import asyncio
from contextlib import contextmanager
import getpass
from hmac import compare_digest
import secrets

import steadkey_ble_regression as ble
from steadkey_items_ble_regression import management_session
from steadkey_usb_cards_regression import connect, expect_status, find_reader, usb_info
from yubikit.core import TRANSPORT
from yubikit.management import CAPABILITY
from yubikit.oath import CredentialData, HASH_ALGORITHM, OATH_TYPE, OathSession


ISSUER = "SteadKey Regression"
SEED = b"12345678901234567890"
CODE = "94287082"
TIME = 59


def check(condition, message):
    if not condition:
        raise AssertionError(message)


@contextmanager
def usb_session(reader, serial):
    with connect(reader) as connection:
        info = usb_info(connection)
        check(info.serial == serial, "USB reader changed after discovery")
        enabled = info.config.enabled_capabilities.get(TRANSPORT.USB, CAPABILITY(0))
        check(enabled & CAPABILITY.OATH, "OATH is not enabled over USB")
        yield OathSession(connection)


def usb_unlock(session, password):
    check(session.has_key and session.locked, "New USB OATH selection must start locked")
    expect_status(session.list_credentials, 0x6982)
    session.validate(session.derive_key(password))
    check(not session.locked, "Yubikit mutual password proof did not unlock USB OATH")


def usb_find(session, label, *, present=True):
    matching = [row for row in session.list_credentials() if row.name == label and row.issuer == ISSUER]
    check(len(matching) == int(present), f"Unexpected USB OATH account count for {label}")
    if present:
        full_name = f"{ISSUER}:{label}".encode("utf-8")
        check(matching[0].id == full_name, "USB uses the complete OATH NAME")
        check(session.calculate_code(matching[0], TIME).value == CODE, "USB RFC 6238 code")
        return matching[0]


async def web_unlock(board, password):
    await board.expect_closed_totp_view()
    opened = await board.open_totp_view(password)
    check(opened[3] is True, "Web must unlock its own password-protected OATH view")


async def web_find(board, capacity, label, *, present=True, digits=8):
    matching = [row for row in await board.pages(18, capacity) if row[1] == label and row.get(6) == ISSUER]
    check(len(matching) == int(present), f"Unexpected Web OATH account count for {label}")
    if present:
        key = matching[0][7]
        check(matching[0].get(2) == CODE[-digits:], "Web list RFC 6238 code")
        shown = await board.management_call(4, {2: key, 3: TIME})
        check(shown[5] == digits and shown[2] == CODE[-digits:], "Web RFC 6238 code")
        return key


async def web_write(board, label, key=None, *, digits=8):
    args = {2: label, 4: 0, 5: digits, 6: 30, 8: ISSUER, 98: board.totp_view}
    args[3 if key is None else 7] = SEED if key is None else key
    saved = await board.management_call(5, args)
    return saved[7]


async def check_damaged_fixture(board, usb, password):
    # Pre-provision one unreadable record and one intact RFC test account.
    # Never inject a storage fault through a production management command.
    page = await board.management_call(18, {2: TIME, 3: 0})
    check(page[2] == page[3] == 2 and len(page[1]) == 2, "Expected exactly two fixture records")
    healthy = [row for row in page[1] if row.get(1) == "Migration" and row.get(6) == ISSUER]
    check(len(healthy) == 1 and healthy[0].get(2) == CODE and sum(90 in row for row in page[1]) == 1,
          "Expected the migration fixture and one unreadable record")
    original = board.oath_id
    await board.set_totp_access(None)
    await board.close_totp_view()
    await board.open_totp_view()
    await board.set_totp_access(password)
    await board.close_totp_view()
    await web_unlock(board, password)
    shown = await board.management_call(4, {2: healthy[0][7], 3: TIME})
    check(board.oath_id == original and shown[2] == CODE, "Old OATH ID, password and healthy account survive")
    usb_unlock(usb, password)
    usb_find(usb, "Migration")
    await board.close_totp_view()
    print("PASS OATH rewrap preserves the healthy account despite a damaged sibling")


async def run(args, pin, password):
    reader = find_reader(args.serial)
    nonce = secrets.token_hex(6)
    first, second, third = (f"Dual {nonce} {suffix}" for suffix in ("web", "usb", "edited"))
    labels = {first, second, third}
    if args.fixture_port:
        from steadkey_fixture_buttons import RelayButtons
        buttons = RelayButtons(args.fixture_port, args.fixture_id)
    else:
        buttons = ble.create_buttons(args.port, quiet=args.quiet, manual=args.manual)
    same_device = mutated = False
    try:
        async with management_session(buttons, pin, args.peer) as (board, peer):
            check(peer.lower() == args.peer.lower(), "BLE connection did not use the designated existing peer")
            # An isolated fixture can fault legacy migration reads after startup.
            hello = await board.private_plain("device.hello", {})
            check(hello.get(3) == 0, "PIN migration must be complete before normal OATH access")
            capacity = (await board.management_call(20))[24]
            with usb_session(reader, args.serial) as usb:
                # Both applets must expose the same OATH salt. Compare PBKDF2
                # with a public fixed string so this witness contains no password.
                # Unlock USB first, then positively verify Web still needs its own proof.
                usb_unlock(usb, password)
                await web_unlock(board, password)
                proof_input = "SteadKey dual OATH identity check"
                check(compare_digest(usb.derive_key(proof_input), ble.oath_derive_key(proof_input, board.oath_id)),
                      "The designated USB and BLE peers do not share the same OATH app")
                same_device = True
                if args.legacy_check_fixture or args.repair_fixture or args.interrupted_fixture:
                    # Start with legacy Check records only. Repeat with only *_key_a
                    # retained on the isolated fixture after the authorized upgrade.
                    # For interrupted updates, only the newer copy has the test credentials.
                    # For repair faults, inject DATA_CORRUPT on either copy or fail repair writes.
                    # Repeat after clearing the fault and rebooting to check persistent recovery.
                    original = board.oath_id
                    usb_find(usb, "Migration")
                    await web_find(board, capacity, "Migration")
                    await board.close_totp_view()
                    usb_find(usb, "Migration")
                    await web_unlock(board, password)
                    check(board.oath_id == original, "OATH identity changed on repeated unlock")
                    await web_find(board, capacity, "Migration")
                    await board.close_totp_view()
                    check((await board.private_plain("device.hello", {})).get(3) == 0,
                          "Repeated unlock unexpectedly entered migration")
                    print("PASS PIN and independent USB/Web OATH unlock and RFC code on dual-copy fixture")
                    return
                if args.damaged_fixture:
                    return await check_damaged_fixture(board, usb, password)
                for label in labels:
                    usb_find(usb, label, present=False)
                mutated = True
                check(await web_write(board, first) == await web_find(board, capacity, first),
                      "Web create returned the ID of the resulting record")
                account = usb_find(usb, first)
                codes = [code for row, code in usb.calculate_all(TIME).items() if row.id == account.id]
                check(len(codes) == 1 and codes[0] and codes[0].value == CODE, "USB CALCULATE ALL RFC 6238 code")
                usb.rename_credential(account.id, second, ISSUER)
                # Reopen the file immediately through the same carrier after a commit.
                usb_find(usb, second)
                usb_find(usb, first, present=False)
                await web_find(board, capacity, first, present=False)
                key = await web_find(board, capacity, second)
                check(await web_write(board, third, key) == await web_find(board, capacity, third),
                      "Web rename returned the ID of the renamed record")
                usb_find(usb, second, present=False)
                account = usb_find(usb, third)
                usb.delete_credential(account.id)
                usb_find(usb, third, present=False)
                await web_find(board, capacity, third, present=False)
                usb.put_credential(CredentialData(first, OATH_TYPE.TOTP, HASH_ALGORITHM.SHA1,
                                                  SEED, issuer=ISSUER, digits=7))
                key = await web_find(board, capacity, first, digits=7)
                key = await web_write(board, second, key, digits=7)
                check(key == await web_find(board, capacity, second, digits=7), "Web rename preserves seven digits")
                await board.management_call(6, {2: key, 98: board.totp_view})
                usb_find(usb, second, present=False)
                usb_find(usb, first, present=False)
                await board.close_totp_view()
        # USB must be able to select and unlock with the Web connection closed.
        with usb_session(reader, args.serial) as usb:
            usb_unlock(usb, password)
            for label in labels:
                usb_find(usb, label, present=False)
        mutated = False
        print("PASS existing S3 pair, independent USB/Web OATH unlock, bidirectional create/read/rename/delete",
              flush=True)
    finally:
        buttons.close()
        if mutated and same_device:
            with usb_session(reader, args.serial) as usb:
                usb_unlock(usb, password)
                for account in usb.list_credentials():
                    if account.issuer == ISSUER and account.name in labels:
                        usb.delete_credential(account.id)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True, type=int, help="Designated SteadKey USB serial number")
    parser.add_argument("--peer", required=True, help="Existing BLE peer identifier of the same S3")
    buttons = parser.add_mutually_exclusive_group(required=True)
    buttons.add_argument("--port", help="Authorized hardware button controller")
    buttons.add_argument("--manual", action="store_true", help="Prompt for a physical management gesture")
    buttons.add_argument("--fixture-port", help="Separate dry-contact fixture serial port")
    parser.add_argument("--fixture-id", help="Eight-character registered fixture ID")
    parser.add_argument("--quiet", action="store_true", help="Do not rely on diagnostic logs")
    fixtures = parser.add_mutually_exclusive_group()
    fixtures.add_argument("--legacy-check-fixture", action="store_true",
                          help="Verify the Migration account on a legacy Check fixture and again with only A retained")
    fixtures.add_argument("--repair-fixture", action="store_true",
                          help="Check unlock and read with a preconfigured read or repair fault on either copy")
    fixtures.add_argument("--interrupted-fixture", action="store_true",
                          help="Preconfigured adjacent generations, only the newer PIN and OATH use test credentials")
    fixtures.add_argument("--damaged-fixture", action="store_true",
                        help="Disposable board only: remove and reinstate the test password with one damaged OATH record")
    args = parser.parse_args()
    if bool(args.fixture_port) != bool(args.fixture_id):
        parser.error("--fixture-port and --fixture-id must be specified together")
    pin = getpass.getpass("SteadKey management PIN: ")
    password = getpass.getpass("Existing OATH password: ")
    isolated = args.damaged_fixture or args.repair_fixture or args.interrupted_fixture or args.legacy_check_fixture
    if isolated and (pin != "1111" or password != "111111a"):
        parser.error("the isolated fixture requires the isolated test credentials")
    if not pin.isascii() or not 4 <= len(pin) <= 63 or not password:
        parser.error("an existing management PIN and OATH access password are required")
    asyncio.run(asyncio.wait_for(run(args, pin.encode(), password), timeout=150))


if __name__ == "__main__":
    main()
