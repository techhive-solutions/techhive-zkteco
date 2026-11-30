import struct
import unittest
from datetime import datetime

from .. import const
from ..exceptions import ZKProtocolError
from ..parsers import (
    AttendanceRecord,
    DeviceUser,
    Finger,
    decode_device_clock,
    encode_device_clock,
    infer_record_size,
    pack_attendance_record,
    pack_template,
    pack_user_record,
    parse_attendance_records,
    parse_free_sizes,
    parse_op_logs,
    parse_options_reply,
    parse_templates,
    parse_user_records,
)


class RecordSizeInferenceTests(unittest.TestCase):
    def test_infers_the_only_matching_candidate(self):
        self.assertEqual(infer_record_size(120, (40, 16)), 40)
        self.assertEqual(infer_record_size(48, (40, 16)), 16)

    def test_reported_count_settles_ambiguous_size(self):
        # 80 bytes is two 40-byte or five 16-byte records
        self.assertEqual(infer_record_size(80, (40, 16), expected_count=2), 40)
        self.assertEqual(infer_record_size(80, (40, 16), expected_count=5), 16)

    def test_ambiguous_size_without_matching_count_raises(self):
        with self.assertRaises(ZKProtocolError):
            infer_record_size(80, (40, 16))
        with self.assertRaises(ZKProtocolError):
            infer_record_size(80, (40, 16), expected_count=3)

    def test_empty_payload_defaults_to_first_candidate(self):
        self.assertEqual(infer_record_size(0, (40, 16)), 40)

    def test_raises_when_nothing_divides_evenly(self):
        with self.assertRaises(ZKProtocolError):
            infer_record_size(41, (40, 16))


class AttendanceRoundTripTests(unittest.TestCase):
    def test_single_record_round_trip(self):
        record = AttendanceRecord(
            uid=7, user_id="1001", timestamp=datetime(2026, 7, 30, 8, 15, 0), status=1, punch=0
        )
        payload = pack_attendance_record(record)
        parsed = parse_attendance_records(payload)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0].uid, 7)
        self.assertEqual(parsed[0].user_id, "1001")
        self.assertEqual(parsed[0].timestamp, record.timestamp)
        self.assertEqual(parsed[0].punch_type, "check_in")
        self.assertEqual(parsed[0].verify_mode, "fingerprint")

    def test_multiple_records_round_trip(self):
        records = [
            AttendanceRecord(uid=i, user_id=str(1000 + i), timestamp=datetime(2026, 7, 30, 8, i % 59, 0), status=0, punch=0)
            for i in range(5)
        ]
        payload = b"".join(pack_attendance_record(r) for r in records)
        parsed = parse_attendance_records(payload)
        self.assertEqual(len(parsed), 5)
        self.assertEqual([p.user_id for p in parsed], [r.user_id for r in records])

    def test_record_with_impossible_date_is_skipped(self):
        good = [
            AttendanceRecord(uid=i, user_id=str(1000 + i), timestamp=datetime(2026, 7, 30, 8, i, 0), status=0, punch=0)
            for i in range(2)
        ]
        # 30 February 2026: day index 29 of month index 1.
        bad_ts = (26 * 12 * 31 + 1 * 31 + 29) * 86400
        bad = struct.pack("<H24sBIB8x", 9, b"1009".ljust(24, b"\0"), 0, bad_ts, 0)
        payload = pack_attendance_record(good[0]) + bad + pack_attendance_record(good[1])
        parsed = parse_attendance_records(payload)
        self.assertEqual([p.user_id for p in parsed], ["1000", "1001"])

    def test_op_log_with_impossible_date_is_skipped(self):
        good_ts = encode_device_clock(datetime(2026, 7, 30, 9, 0, 0))
        bad_ts = (26 * 12 * 31 + 1 * 31 + 29) * 86400
        payload = struct.pack("<HHI4H", 3, 1, bad_ts, 0, 0, 0, 0) + struct.pack(
            "<HHI4H", 4, 1, good_ts, 0, 0, 0, 0
        )
        logs = parse_op_logs(payload)
        self.assertEqual([log.operation for log in logs], [4])

    def test_unknown_punch_and_verify_mode_decode_safely(self):
        record = AttendanceRecord(uid=1, user_id="1", timestamp=datetime(2026, 1, 1), status=99, punch=99)
        payload = pack_attendance_record(record)
        parsed = parse_attendance_records(payload)[0]
        self.assertEqual(parsed.punch_type, const.DEFAULT_PUNCH_TYPE)
        self.assertEqual(parsed.verify_mode, const.DEFAULT_VERIFY_MODE)


class UserRoundTripTests(unittest.TestCase):
    def test_single_user_round_trip(self):
        payload = pack_user_record(
            uid=3, user_id="1001", name="Jane Doe", privilege=0, password="", group_id="1", card=12345
        )
        users = parse_user_records(payload)
        self.assertEqual(len(users), 1)
        self.assertEqual(users[0].uid, 3)
        self.assertEqual(users[0].user_id, "1001")
        self.assertEqual(users[0].name, "Jane Doe")
        self.assertEqual(users[0].card, 12345)

    def test_multiple_users_round_trip(self):
        payload = b"".join(
            pack_user_record(uid=i, user_id=str(1000 + i), name=f"User {i}") for i in range(4)
        )
        users = parse_user_records(payload)
        self.assertEqual(len(users), 4)
        self.assertEqual([u.user_id for u in users], [str(1000 + i) for i in range(4)])

    def test_group_zero_round_trips(self):
        payload = pack_user_record(uid=5, user_id="1005", name="Group Zero", group_id="0")
        self.assertEqual(parse_user_records(payload)[0].group_id, "0")

    def test_non_numeric_group_raises(self):
        with self.assertRaises(ValueError):
            pack_user_record(uid=6, user_id="1006", name="Bad Group", group_id="staff")


class TemplateRoundTripTests(unittest.TestCase):
    def test_single_template_round_trip(self):
        finger = Finger(uid=5, fid=0, valid=True, template=b"\x01\x02\x03\x04")
        payload = pack_template(finger)
        parsed = parse_templates(payload)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0].uid, 5)
        self.assertEqual(parsed[0].template, b"\x01\x02\x03\x04")

    def test_multiple_templates_of_different_sizes(self):
        fingers = [
            Finger(uid=1, fid=0, valid=True, template=b"a" * 10),
            Finger(uid=1, fid=1, valid=True, template=b"b" * 512),
            Finger(uid=2, fid=0, valid=False, template=b""),
        ]
        payload = b"".join(pack_template(f) for f in fingers)
        parsed = parse_templates(payload)
        self.assertEqual(len(parsed), 3)
        self.assertEqual(parsed[1].template, b"b" * 512)
        self.assertFalse(parsed[2].valid)


class DeviceClockTests(unittest.TestCase):
    def test_round_trip(self):
        dt = datetime(2026, 7, 30, 14, 5, 9)
        self.assertEqual(decode_device_clock(encode_device_clock(dt)), dt)

    def test_round_trip_year_boundary(self):
        dt = datetime(2030, 1, 1, 0, 0, 0)
        self.assertEqual(decode_device_clock(encode_device_clock(dt)), dt)


class OptionsAndSizesTests(unittest.TestCase):
    def test_parse_options_reply(self):
        payload = b"~SerialNumber=ABC123,~DeviceName=Gate1,~Platform=ZMM220\x00"
        options = parse_options_reply(payload)
        self.assertEqual(options["~SerialNumber"], "ABC123")
        self.assertEqual(options["~DeviceName"], "Gate1")
        self.assertEqual(options["~Platform"], "ZMM220")

    def test_parse_free_sizes(self):
        import struct

        payload = struct.pack("<4I", 50, 30, 12000, 100000)
        sizes = parse_free_sizes(payload)
        self.assertEqual(sizes["user_count"], 50)
        self.assertEqual(sizes["fp_count"], 30)
        self.assertEqual(sizes["record_count"], 12000)
        self.assertEqual(sizes["record_capacity"], 100000)

    def test_parse_free_sizes_documented_layout(self):
        import struct

        values = [0] * 23
        values[4], values[6], values[8] = 50, 30, 12000
        values[14], values[15], values[16] = 3000, 1000, 100000
        values[20], values[22] = 5, 400
        sizes = parse_free_sizes(struct.pack("<23I", *values))
        self.assertEqual(sizes["user_count"], 50)
        self.assertEqual(sizes["fp_count"], 30)
        self.assertEqual(sizes["record_count"], 12000)
        self.assertEqual(sizes["user_capacity"], 1000)
        self.assertEqual(sizes["record_capacity"], 100000)
        self.assertEqual(sizes["face_count"], 5)
        self.assertEqual(sizes["face_capacity"], 400)

    def test_parse_free_sizes_empty(self):
        sizes = parse_free_sizes(b"")
        self.assertEqual(sizes["user_count"], 0)
        self.assertEqual(sizes["record_capacity"], 0)


if __name__ == "__main__":
    unittest.main()
