"""ZkDriver against a scripted connection: checks the bytes each operation
puts on the wire and how replies are assembled. Plain unittest."""

import socket
import struct
import unittest
from datetime import datetime
from unittest import mock

from .. import const
from ..connection import Connection
from ..driver import ZkDriver
from ..exceptions import (
    ZKCommandError,
    ZKLogChangedError,
    ZKTimeoutError,
    ZKUnsupportedError,
)
from ..parsers import (
    AttendanceRecord,
    DeviceUser,
    Finger,
    encode_device_clock,
    pack_attendance_record,
    pack_template,
    pack_user_record,
    parse_live_attendance,
    parse_op_logs,
)
from ..protocol import pack_header

ACK = (const.CMD_ACK_OK, b"")


class ScriptedConnection(Connection):
    """Replies to send_command() from a script instead of a socket, and
    records every (command, payload) sent."""

    def __init__(self, replies=(), frames=()):
        super().__init__("192.0.2.1", 4370)
        self.replies = list(replies)
        self.frames = list(frames)
        self.sent = []

    def send_command(self, command, payload, expect_reply=True):
        self.sent.append((command, payload))
        if not expect_reply:
            return command, 0, 0, b""
        reply, reply_payload = self.replies.pop(0) if self.replies else ACK
        return reply, 0, 0, reply_payload

    def _recv_frame(self):
        return self.frames.pop(0)


def _driver(conn):
    driver = ZkDriver("192.0.2.1")
    driver._conn = conn
    return driver


def _sizes(users=0, records=0):
    values = [0] * 20
    values[4], values[8] = users, records
    return (const.CMD_ACK_OK, struct.pack("<20I", *values))


class BufferedReadTests(unittest.TestCase):
    def test_small_table_comes_back_inline(self):
        conn = ScriptedConnection([(const.CMD_DATA, b"TABLE")])
        self.assertEqual(conn.read_buffered(const.CMD_ATTLOG_RRQ), b"TABLE")
        command, payload = conn.sent[0]
        self.assertEqual(command, const.CMD_PREPARE_BUFFER)
        self.assertEqual(payload, struct.pack("<bhii", 1, const.CMD_ATTLOG_RRQ, 0, 0))

    def test_large_table_is_read_in_windows(self):
        total = const.MAX_BUFFER_CHUNK + 10
        conn = ScriptedConnection(
            [
                (const.CMD_ACK_OK, b"\x00" + struct.pack("<I", total)),
                (const.CMD_DATA, b"a" * const.MAX_BUFFER_CHUNK),
                (const.CMD_DATA, b"b" * 10),
                ACK,  # CMD_FREE_DATA
            ]
        )
        data = conn.read_buffered(const.CMD_DB_RRQ, const.FCT_FINGERTMP)

        self.assertEqual(len(data), total)
        windows = [p for c, p in conn.sent if c == const.CMD_READ_BUFFER]
        self.assertEqual(
            windows,
            [struct.pack("<ii", 0, const.MAX_BUFFER_CHUNK),
             struct.pack("<ii", const.MAX_BUFFER_CHUNK, 10)],
        )
        self.assertEqual(conn.sent[-1][0], const.CMD_FREE_DATA)

    def test_window_delivered_as_chunked_data(self):
        chunk = pack_header(const.CMD_DATA, 0, 0, b"xyz")
        conn = ScriptedConnection(
            [
                (const.CMD_ACK_OK, b"\x00" + struct.pack("<I", 3)),
                (const.CMD_PREPARE_DATA, struct.pack("<I", 3)),
                ACK,
            ],
            frames=[chunk, pack_header(const.CMD_ACK_OK, 0, 0, b"")],
        )
        self.assertEqual(conn.read_buffered(const.CMD_ATTLOG_RRQ), b"xyz")

    def test_read_table_falls_back_to_the_buffer(self):
        conn = ScriptedConnection(
            [(const.CMD_ACK_ERROR, b""), (const.CMD_DATA, b"TABLE")]
        )
        self.assertEqual(conn.read_table(const.CMD_USERTEMP_RRQ, const.FCT_USER), b"TABLE")
        self.assertEqual(conn.sent[0], (const.CMD_USERTEMP_RRQ, bytes([const.FCT_USER])))
        self.assertEqual(conn.sent[1][0], const.CMD_PREPARE_BUFFER)


class ConnectionSocketTests(unittest.TestCase):
    def test_socket_timeout_mid_bulk_read_raises_zk_timeout(self):
        class TimingOut(ScriptedConnection):
            def _recv_frame(self):
                if self.frames:
                    return self.frames.pop(0)
                raise socket.timeout("timed out")

        conn = TimingOut(frames=[pack_header(const.CMD_DATA, 0, 0, b"abc")])
        with self.assertRaises(ZKTimeoutError):
            conn._read_chunked(struct.pack("<I", 6))

    def test_udp_connection_skips_the_tcp_pre_flight_check(self):
        conn = Connection("192.0.2.1", 4370, protocol="udp")
        with mock.patch.object(socket, "create_connection") as create_connection, \
                mock.patch.object(Connection, "_open_socket", return_value=mock.Mock()), \
                mock.patch.object(
                    Connection, "send_command", return_value=(const.CMD_ACK_OK, 1, 0, b"")
                ):
            conn.connect()
        create_connection.assert_not_called()


class DriverCommandTests(unittest.TestCase):
    def test_get_users_through_buffer_fallback(self):
        table = pack_user_record(uid=1, user_id="1001", name="Jane")
        conn = ScriptedConnection(
            [
                _sizes(users=1),
                (const.CMD_ACK_ERROR, b""),
                (const.CMD_DATA, struct.pack("<I", len(table)) + table),
            ]
        )
        users = _driver(conn).get_users()
        self.assertEqual([(u.uid, u.user_id) for u in users], [(1, "1001")])

    def test_delete_user_resolves_user_id_to_slot(self):
        table = pack_user_record(uid=7, user_id="1001", name="Jane")
        conn = ScriptedConnection(
            [_sizes(users=1), (const.CMD_ACK_DATA, struct.pack("<I", len(table)) + table), ACK]
        )
        self.assertTrue(_driver(conn).delete_user("1001"))
        self.assertEqual(conn.sent[-1], (const.CMD_DELETE_USER, struct.pack("<H", 7)))

    def test_delete_unknown_user_sends_nothing(self):
        conn = ScriptedConnection([_sizes(), (const.CMD_ACK_OK, b"")])
        self.assertFalse(_driver(conn).delete_user("404"))
        self.assertNotIn(const.CMD_DELETE_USER, [c for c, _ in conn.sent])

    def test_clear_attendance_locks_the_device_around_the_clear(self):
        record = pack_attendance_record(
            AttendanceRecord(uid=1, user_id="1", timestamp=datetime(2026, 7, 30, 8), status=1, punch=0)
        )
        conn = ScriptedConnection(
            [ACK, _sizes(records=1), (const.CMD_ACK_DATA, struct.pack("<I", 40) + record), ACK, ACK]
        )
        self.assertEqual(_driver(conn).clear_attendance(expected_count=1), 1)
        commands = [c for c, _ in conn.sent]
        self.assertEqual(commands[0], const.CMD_DISABLE_DEVICE)
        self.assertEqual(commands[-2:], [const.CMD_CLEAR_ATTLOG, const.CMD_ENABLE_DEVICE])

    def test_changed_log_is_not_cleared_and_device_is_re_enabled(self):
        conn = ScriptedConnection([ACK, _sizes(), (const.CMD_ACK_OK, b""), ACK])
        with self.assertRaises(ZKLogChangedError):
            _driver(conn).clear_attendance(expected_count=3)
        commands = [c for c, _ in conn.sent]
        self.assertNotIn(const.CMD_CLEAR_ATTLOG, commands)
        self.assertEqual(commands[-1], const.CMD_ENABLE_DEVICE)

    def test_simple_command_payloads(self):
        cases = [
            (lambda d: d.unlock(3), const.CMD_UNLOCK, struct.pack("<I", 30)),
            (lambda d: d.disable_device(), const.CMD_DISABLE_DEVICE, b""),
            (lambda d: d.disable_device(5), const.CMD_DISABLE_DEVICE, struct.pack("<I", 5)),
            (lambda d: d.enable_device(), const.CMD_ENABLE_DEVICE, b""),
            (lambda d: d.poweroff(), const.CMD_POWEROFF, b""),
            (lambda d: d.refresh_data(), const.CMD_REFRESHDATA, b""),
            (lambda d: d.test_voice(2), const.CMD_TESTVOICE, struct.pack("<I", 2)),
            (lambda d: d.delete_user_template(7, 3), const.CMD_DELETE_USERTEMP, struct.pack("<HB", 7, 3)),
            (lambda d: d.delete_user_face(7), const.CMD_DELETE_USERTEMP,
             struct.pack("<HB", 7, const.FACE_TEMPLATE_FID)),
            (lambda d: d.clear_data(), const.CMD_CLEAR_DATA, b""),
            (lambda d: d.clear_users(), const.CMD_CLEAR_DATA, bytes([const.FCT_USER])),
            (lambda d: d.clear_admins(), const.CMD_CLEAR_ADMIN, b""),
            (lambda d: d.clear_op_logs(), const.CMD_CLEAR_OPLOG, b""),
            (lambda d: d.reg_event(const.EF_ATTLOG), const.CMD_REG_EVENT, struct.pack("<I", 1)),
            (lambda d: d.cancel_capture(), const.CMD_CANCELCAPTURE, b""),
            (lambda d: d.verify_user(), const.CMD_STARTVERIFY, b""),
            (lambda d: d.get_tz_info(2), const.CMD_TZ_RRQ, struct.pack("<I", 2)),
        ]
        for call, command, payload in cases:
            conn = ScriptedConnection()
            call(_driver(conn))
            self.assertEqual(conn.sent[0], (command, payload), command)

    def test_template_upload_is_followed_by_a_refresh(self):
        conn = ScriptedConnection()
        driver = _driver(conn)
        user = DeviceUser(uid=7, user_id="1001", name="")
        driver.save_user_template(user, [Finger(uid=3, fid=1, valid=True, template=b"\x01\x02")])

        commands = [command for command, _payload in conn.sent]
        self.assertEqual(
            commands,
            [const.CMD_PREPARE_DATA, const.CMD_DATA, const.CMD_FREE_DATA, const.CMD_REFRESHDATA],
        )
        staged = conn.sent[1][1]
        self.assertEqual(staged, pack_template(Finger(uid=7, fid=1, valid=True, template=b"\x01\x02")))

    def test_rejected_command_raises(self):
        conn = ScriptedConnection([(const.CMD_ACK_ERROR, b"")])
        with self.assertRaises(ZKCommandError):
            _driver(conn).unlock()

    def test_set_option_writes_then_applies(self):
        conn = ScriptedConnection()
        _driver(conn).set_option("DaylightSavingTimeOn", 1)
        self.assertEqual(
            conn.sent,
            [(const.CMD_OPTIONS_WRQ, b"DaylightSavingTimeOn=1\x00"), (const.CMD_REFRESHOPTION, b"")],
        )

    def test_network_params_from_options(self):
        conn = ScriptedConnection(
            [
                (const.CMD_ACK_OK, b"IPAddress=10.0.0.5\x00"),
                (const.CMD_ACK_OK, b"NetMask=255.255.255.0\x00"),
                (const.CMD_ACK_OK, b"GATEIPAddress=10.0.0.1\x00"),
            ]
        )
        self.assertEqual(
            _driver(conn).get_network_params(),
            {"ip": "10.0.0.5", "mask": "255.255.255.0", "gateway": "10.0.0.1"},
        )

    def test_options_are_requested_one_key_at_a_time(self):
        # A ZLM60_TFT 6.60 (K40/ID) answers a comma-joined request with an
        # empty reply, so a multi-key read must never be sent as one request.
        conn = ScriptedConnection(
            [(const.CMD_ACK_OK, b"~SerialNumber=TEST0000000001\x00"), (const.CMD_ACK_OK, b"\x00")]
        )
        options = _driver(conn).get_options(["~SerialNumber", "~DeviceName"])
        self.assertEqual(options, {"~SerialNumber": "TEST0000000001"})
        self.assertEqual(
            conn.sent,
            [
                (const.CMD_OPTIONS_RRQ, b"~SerialNumber\x00"),
                (const.CMD_OPTIONS_RRQ, b"~DeviceName\x00"),
            ],
        )

    def test_info_reads_each_option_and_the_firmware_version(self):
        # Replies as a K40/ID returned them.
        conn = ScriptedConnection(
            [
                (const.CMD_ACK_OK, b"~SerialNumber=TEST0000000001\x00"),
                (const.CMD_ACK_OK, b"~DeviceName=K40/ID\x00"),
                (const.CMD_ACK_OK, b"~Platform=ZLM60_TFT\x00"),
                (const.CMD_ACK_OK, b"Ver 6.60 Sep 19 2019\x00"),
                _sizes(users=53, records=32590),
            ]
        )
        info = _driver(conn).info()
        self.assertEqual(info.serial, "TEST0000000001")
        self.assertEqual(info.device_name, "K40/ID")
        self.assertEqual(info.platform, "ZLM60_TFT")
        # The firmware string, not the ~ZKFPVersion algorithm number.
        self.assertEqual(info.firmware, "Ver 6.60 Sep 19 2019")
        self.assertEqual((info.user_count, info.record_count), (53, 32590))
        self.assertEqual(conn.sent[3], (const.CMD_GET_VERSION, b""))

    def test_info_survives_a_refused_version_read(self):
        conn = ScriptedConnection(
            [ACK, ACK, ACK, (const.CMD_ACK_ERROR, b""), _sizes(users=1)]
        )
        info = _driver(conn).info()
        self.assertEqual(info.firmware, "")
        self.assertEqual(info.user_count, 1)

    def test_photos_and_files_are_refused(self):
        driver = _driver(ScriptedConnection())
        for call in (
            lambda: driver.get_user_pic("1"),
            lambda: driver.set_user_pic("1", b""),
            lambda: driver.delete_user_pic("1"),
            lambda: driver.send_file("x", b""),
        ):
            with self.assertRaises(ZKUnsupportedError):
                call()


class EventParserTests(unittest.TestCase):
    def test_long_id_attendance_event(self):
        payload = struct.pack("<24sBB6s4x", b"1001", 1, 0, bytes([26, 7, 30, 8, 15, 0]))
        (record,) = parse_live_attendance(payload)
        self.assertEqual(record.user_id, "1001")
        self.assertEqual(record.timestamp, datetime(2026, 7, 30, 8, 15, 0))
        self.assertEqual(record.punch_type, "check_in")

    def test_short_id_attendance_event(self):
        payload = struct.pack("<HBB6s", 42, 1, 1, bytes([26, 7, 30, 17, 0, 5]))
        (record,) = parse_live_attendance(payload)
        self.assertEqual(record.uid, 42)
        self.assertEqual(record.punch_type, "check_out")

    def test_op_log_records(self):
        ts = encode_device_clock(datetime(2026, 7, 30, 9, 0, 0))
        payload = struct.pack("<HHI4H", 3, 1, ts, 1, 2, 3, 4) * 2
        logs = parse_op_logs(payload)
        self.assertEqual(len(logs), 2)
        self.assertEqual((logs[0].operation, logs[0].admin_id), (3, 1))
        self.assertEqual(logs[0].timestamp, datetime(2026, 7, 30, 9, 0, 0))
        self.assertEqual(logs[0].params, (1, 2, 3, 4))


if __name__ == "__main__":
    unittest.main()
