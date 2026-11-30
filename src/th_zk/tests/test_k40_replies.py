"""Replies captured from a ZKTeco K40/ID (platform ZLM60_TFT, firmware
"Ver 6.60 Sep 19 2019"), 2026-11-17.

Every byte outside a name or a template body is as the device sent it.
Names are replaced with test names and template bodies with filler, so no
employee's name or fingerprint is kept here."""

import struct
import unittest

from .. import const
from ..exceptions import ZKUnsupportedError
from ..parsers import Finger, pack_template, pack_user_record, parse_templates, parse_user_records
from .test_driver import ScriptedConnection, _driver

# Two 72-byte user records. Slot 1 holds user "1" (an admin, privilege 14);
# slot 28 holds user "3": slot and user ID differ on 45 of that device's 53
# users.
USER_SLOT_1 = bytes.fromhex(
    "01000e000000000000000054455354205553455220410000000000000000000000000000"
    "000000010000010000000000310000000000000000000000000000000000000000000000"
)
USER_SLOT_28 = bytes.fromhex(
    "1c0000000000000000000054455354205553455220420000000000000000000000000000"
    "000000010000010000000000330000000000000000000000000000000000000000000000"
)

# The first two template-table record headers: size (header included), uid,
# fid, valid. The table held 55 records in 53,364 bytes.
TEMPLATE_HEADER_1 = bytes.fromhex("7a0301000601")  # 890 bytes, uid 1, finger 6
TEMPLATE_HEADER_2 = bytes.fromhex("d20306000601")  # 978 bytes, uid 6, finger 6


def _template_table():
    body_1 = b"\xa1" * (890 - 6)
    body_2 = b"\xb2" * (978 - 6)
    return TEMPLATE_HEADER_1 + body_1 + TEMPLATE_HEADER_2 + body_2, body_1, body_2


class K40UserRecordTests(unittest.TestCase):
    def test_user_id_is_read_from_byte_48_not_the_slot(self):
        users = parse_user_records(USER_SLOT_1 + USER_SLOT_28, expected_count=2)
        self.assertEqual(
            [(u.uid, u.user_id, u.privilege, u.group_id) for u in users],
            [(1, "1", 14, "1"), (28, "3", 0, "1")],
        )

    def test_packed_record_matches_the_device_layout(self):
        packed = pack_user_record(uid=28, user_id="3", name="TEST USER B", group_id="1")
        self.assertEqual(packed, USER_SLOT_28)

    def test_group_defaults_to_one_like_the_device(self):
        packed = pack_user_record(uid=28, user_id="3", name="TEST USER B")
        self.assertEqual(packed, USER_SLOT_28)


class K40TemplateTests(unittest.TestCase):
    def test_template_table_records_carry_their_own_size(self):
        table, body_1, body_2 = _template_table()
        fingers = parse_templates(table)
        self.assertEqual(
            [(f.uid, f.fid, f.valid, f.template) for f in fingers],
            [(1, 6, True, body_1), (6, 6, True, body_2)],
        )

    def test_pack_template_writes_the_table_layout(self):
        _table, body_1, _body_2 = _template_table()
        packed = pack_template(Finger(uid=1, fid=6, valid=True, template=body_1))
        self.assertEqual(packed[:6], TEMPLATE_HEADER_1)

    def test_single_template_read_is_the_bare_template_plus_padding(self):
        _table, body_1, _body_2 = _template_table()
        conn = ScriptedConnection([(const.CMD_ACK_DATA, body_1 + b"\x00" * 6)])
        fingers = _driver(conn).get_user_template(1, 6)
        self.assertEqual(fingers, [Finger(uid=1, fid=6, valid=True, template=body_1)])
        self.assertEqual(conn.sent, [(const.CMD_USERTEMP_RRQ, struct.pack("<HB", 1, 6))])

    def test_finger_without_template_reads_as_empty(self):
        # the K40/ID answers 4993 for a finger it holds no template for
        conn = ScriptedConnection([(4993, b"")])
        self.assertEqual(_driver(conn).get_user_template(1, 0), [])


class K40StateTests(unittest.TestCase):
    def test_state_read_unknown_to_firmware_is_unsupported(self):
        conn = ScriptedConnection([(0xFFFF, b"")])
        with self.assertRaises(ZKUnsupportedError):
            _driver(conn).get_state()


if __name__ == "__main__":
    unittest.main()
