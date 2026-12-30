"""Run only under gomalock 98629d7, never imports sesame_protocol."""

import asyncio
import json
from struct import pack

from gomalock._ble_transport import generate_header
from gomalock._const import ItemCode as I
from gomalock._const import OpCode as O
from gomalock._os3_cipher import OS3Cipher, generate_session_key
from gomalock._os3_protocol import SesameOS3Protocol, create_history_tag
from gomalock._protocol_types import SesameCommand
from gomalock._sesame5 import Sesame5MechStatus


async def trace():
    secret = bytes(range(16))
    token = bytes.fromhex("01234567")
    sender = OS3Cipher(token, generate_session_key(secret, token))
    data = {}
    publishes = []
    client = SesameOS3Protocol("offline", publishes.append, lambda: None)
    transport = client._ble_device
    client._session_token_future = asyncio.get_running_loop().create_future()

    def notify(name, op, item, payload, encrypted=True):
        body = bytes([op.value, item.value]) + payload
        frame = generate_header(True, True, encrypted) + (
            sender.encrypt(body) if encrypted else body
        )
        data[name] = frame.hex()
        transport.on_notification(None, bytearray(frame))

    class InMemoryGatt:
        is_connected = True

        async def write_gatt_char(self, uuid, packet, response):
            data.setdefault(action, []).append(packet.hex())
            if packet[0] & 6:
                notify(reply, O.RESPONSE, item, result)

    transport._bleak_client = InMemoryGatt()
    notify("initial", O.PUBLISH, I.INITIAL, token, False)
    action, reply, item, result = "login", "accepted", I.LOGIN, pack("<BI", 0, 123456)
    timestamp = await client.login(secret)
    assert timestamp == 123456
    notify("settings", O.PUBLISH, I.MECH_SETTING, pack("<hhh", -90, 30, 120))

    def status(name, position, target, flags):
        notify(
            name, O.PUBLISH, I.MECH_STATUS, pack("<HhhB", 2800, target, position, flags)
        )
        decoded = Sesame5MechStatus.from_payload(publishes[-1].payload)
        assert decoded.position == position
        assert decoded.is_in_lock_range == bool(flags & 2)
        assert decoded.is_in_unlock_range == bool(flags & 4)

    status("open", 30, -32768, 20)
    action, reply, item, result = "lock", "lock_ack", I.LOCK, bytes(1)
    await client.send_command(
        SesameCommand(item, create_history_tag("abcdefghijklmnopqrst")), True
    )
    status("moving", -15, -90, 0)
    status("closed", -90, -32768, 18)
    action, reply, item = "unlock", "unlock_ack", I.UNLOCK
    await client.send_command(SesameCommand(item, create_history_tag("")), True)
    status("both", 0, 30, 22)
    status("manual", 30, -32768, 20)
    return data


if __name__ == "__main__":
    print(json.dumps(asyncio.run(trace()), indent=2))
