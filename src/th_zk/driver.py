"""ZkDriver: the only class the Odoo layer touches. One method per device
operation: session and device control, info and options, clock,
attendance and operation logs, users, fingerprint and face templates,
remote enrolment and verification, and real-time events.
"""

import struct
import time

from . import const
from .connection import Connection
from .exceptions import (
    ZKCommandError,
    ZKError,
    ZKLogChangedError,
    ZKTimeoutError,
    ZKUnsupportedError,
)
from .parsers import (
    DeviceInfo,
    DeviceUser,
    Finger,
    decode_device_clock,
    encode_device_clock,
    pack_template,
    pack_user_record,
    parse_attendance_records,
    parse_free_sizes,
    parse_live_attendance,
    parse_op_logs,
    parse_options_reply,
    parse_templates,
    parse_user_records,
)


def _strip_table_size_header(payload):
    """CMD_USERTEMP_RRQ/CMD_ATTLOG_RRQ content is itself prefixed with a
    4-byte little-endian total-size field, ahead of the fixed-width records
    -- separate from (and in addition to) the CMD_PREPARE_DATA/CMD_DATA
    transport-level size already consumed by Connection._read_chunked."""
    return payload[4:] if len(payload) >= 4 else payload


# trailing bytes on a single-template read; see get_user_template
_TEMPLATE_READ_PADDING = b"\x00" * 6


class ZkDriver:
    def __init__(self, host, port=4370, timeout=30, password=0, protocol="tcp", omit_ping=False):
        self._conn = Connection(
            host, port, timeout=timeout, password=password, protocol=protocol, omit_ping=omit_ping
        )

    def __enter__(self):
        return self.connect()

    def __exit__(self, exc_type, exc, tb):
        self.disconnect()

    def connect(self):
        self._conn.connect()
        return self

    def disconnect(self):
        self._conn.disconnect()

    def is_reachable(self):
        """Whether the device accepts a TCP connection on its port, without
        opening a session."""
        try:
            self._conn._preflight_check()
        except ZKError:
            return False
        return True

    def test_connection(self):
        self.connect()
        try:
            return self.info()
        finally:
            self.disconnect()

    def _command(self, command, payload=b"", error="device rejected the command"):
        """Send a command that must be acknowledged; return the reply payload."""
        reply, _sid, _rid, reply_payload = self._conn.send_command(command, payload)
        if reply == const.CMD_ACK_UNKNOWN:
            raise ZKUnsupportedError(f"this device's firmware doesn't know command {command}")
        if reply not in const.OK_REPLY_CODES:
            raise ZKCommandError(command, reply, error)
        return reply_payload

    # -- device control -----------------------------------------------------

    def enable_device(self):
        """Give the keypad and sensors back to users after disable_device()."""
        self._command(const.CMD_ENABLE_DEVICE, error="device refused to re-enable")

    def disable_device(self, timeout=0):
        """Lock the keypad and sensors (the device shows "working"), so
        nobody punches or enrols mid-operation. With `timeout` seconds the
        device re-enables itself even if enable_device() never arrives."""
        payload = struct.pack("<I", timeout) if timeout else b""
        self._command(const.CMD_DISABLE_DEVICE, payload, error="device refused to disable")

    def refresh_data(self):
        """Make the device reload its user/template tables after writes."""
        self._command(const.CMD_REFRESHDATA, error="device refused to refresh data")

    def free_data(self):
        """Release any table the device still holds staged for a read."""
        self._command(const.CMD_FREE_DATA, error="device refused to free data")

    def poweroff(self):
        self._command(const.CMD_POWEROFF, error="device rejected power off")

    def unlock(self, seconds=3):
        """Open the door relay for `seconds`."""
        self._command(
            const.CMD_UNLOCK, struct.pack("<I", int(seconds * 10)), error="device refused to unlock"
        )

    def test_voice(self, index=0):
        """Play one of the device's built-in voice prompts."""
        self._command(const.CMD_TESTVOICE, struct.pack("<I", index), error="device refused voice test")

    def get_state(self):
        """The device's machine-state word (idle, enrolling, verifying...)."""
        payload = self._command(const.CMD_STATE_RRQ, error="device refused state read")
        return struct.unpack("<I", payload[:4])[0] if len(payload) >= 4 else 0

    # -- options --------------------------------------------------------------

    def get_options(self, names):
        """{name: value} for the given option keys; missing keys are left out.

        One request per key: firmware such as ZLM60_TFT 6.60 answers a
        comma-joined request with nothing at all."""
        options = {}
        for name in names:
            request = name.encode("latin-1") + b"\x00"
            _cmd, _sid, _rid, reply = self._conn.send_command(const.CMD_OPTIONS_RRQ, request)
            options.update(parse_options_reply(reply))
        return options

    def get_option(self, name, default=""):
        return self.get_options([name]).get(name, default)

    def set_option(self, name, value):
        """Write one option and make the device apply it."""
        self._command(
            const.CMD_OPTIONS_WRQ,
            f"{name}={value}".encode("latin-1") + b"\x00",
            error=f"device rejected option {name}",
        )
        self._command(const.CMD_REFRESHOPTION, error="device refused to apply options")

    def get_firmware_version(self):
        payload = self._command(const.CMD_GET_VERSION, error="device refused version read")
        return payload.split(b"\x00", 1)[0].decode("latin-1", errors="replace")

    def get_serialnumber(self):
        return self.get_option(const.OPT_SERIAL)

    def get_platform(self):
        return self.get_option(const.OPT_PLATFORM)

    def get_device_name(self):
        return self.get_option(const.OPT_DEVICE_NAME)

    def get_mac(self):
        return self.get_option(const.OPT_MAC)

    def get_fp_version(self):
        return self.get_option(const.OPT_FP_VERSION)

    def get_face_version(self):
        return self.get_option(const.OPT_FACE_VERSION)

    def get_face_fun_on(self):
        return self.get_option(const.OPT_FACE_FUN_ON) == "1"

    def get_extend_fmt(self):
        return self.get_option(const.OPT_EXTEND_FMT)

    def get_user_extend_fmt(self):
        return self.get_option(const.OPT_USER_EXTEND_FMT)

    def get_compat_old_firmware(self):
        return self.get_option(const.OPT_COMPAT_OLD_FIRMWARE)

    def get_pin_width(self):
        value = self.get_option(const.OPT_PIN_WIDTH)
        return int(value) if value.isdigit() else 0

    def get_network_params(self):
        options = self.get_options([const.OPT_IP, const.OPT_NETMASK, const.OPT_GATEWAY])
        return {
            "ip": options.get(const.OPT_IP, ""),
            "mask": options.get(const.OPT_NETMASK, ""),
            "gateway": options.get(const.OPT_GATEWAY, ""),
        }

    def set_sdk_build_1(self):
        """Ask the device for the extended (SDK build 1) record formats."""
        self.set_option(const.OPT_SDK_BUILD, 1)

    def get_dst(self):
        """Daylight-saving settings: {"enabled", "start", "end"} as the
        device stores them."""
        options = self.get_options([const.OPT_DST_ON, const.OPT_DST_START, const.OPT_DST_END])
        return {
            "enabled": options.get(const.OPT_DST_ON, "0") == "1",
            "start": options.get(const.OPT_DST_START, ""),
            "end": options.get(const.OPT_DST_END, ""),
        }

    def set_dst(self, enabled, start=None, end=None):
        self.set_option(const.OPT_DST_ON, 1 if enabled else 0)
        if start is not None:
            self.set_option(const.OPT_DST_START, start)
        if end is not None:
            self.set_option(const.OPT_DST_END, end)

    def get_tz_info(self, index):
        """Raw access time-zone table entry `index`."""
        return self._command(
            const.CMD_TZ_RRQ, struct.pack("<I", index), error="device refused time-zone read"
        )

    def set_tz_info(self, index, data):
        self._command(
            const.CMD_TZ_WRQ, struct.pack("<I", index) + bytes(data),
            error="device refused time-zone write",
        )

    # -- info / clock -----------------------------------------------------

    def info(self):
        options = self.get_options([const.OPT_SERIAL, const.OPT_DEVICE_NAME, const.OPT_PLATFORM])
        try:
            firmware = self.get_firmware_version()
        except (ZKCommandError, ZKUnsupportedError):
            firmware = ""
        sizes = self._free_sizes()
        return DeviceInfo(
            serial=options.get(const.OPT_SERIAL, ""),
            firmware=firmware,
            platform=options.get(const.OPT_PLATFORM, ""),
            device_name=options.get(const.OPT_DEVICE_NAME, ""),
            user_count=sizes["user_count"],
            record_count=sizes["record_count"],
            record_capacity=sizes["record_capacity"],
            fp_count=sizes["fp_count"],
        )

    def _free_sizes(self):
        _cmd, _sid, _rid, sizes_reply = self._conn.send_command(const.CMD_GET_FREE_SIZES, b"")
        return parse_free_sizes(sizes_reply)

    def read_sizes(self):
        """Every counter the device reports: users, fingerprints, faces and
        records, with their capacities and remaining space when known."""
        return self._free_sizes()

    def get_time(self):
        _cmd, _sid, _rid, payload = self._conn.send_command(const.CMD_GET_TIME, b"")
        (value,) = struct.unpack("<I", payload[:4])
        return decode_device_clock(value)

    def set_time(self, dt):
        value = encode_device_clock(dt)
        command, _sid, _rid, _payload = self._conn.send_command(
            const.CMD_SET_TIME, struct.pack("<I", value)
        )
        if command not in const.OK_REPLY_CODES:
            raise ZKCommandError(const.CMD_SET_TIME, command, "device rejected time set")

    def restart(self):
        command, _sid, _rid, _payload = self._conn.send_command(const.CMD_RESTART, b"")
        if command not in const.OK_REPLY_CODES:
            raise ZKCommandError(const.CMD_RESTART, command, "device rejected restart")

    # -- attendance -----------------------------------------------------------

    def get_attendance(self):
        # the count only settles payloads that fit more than one record size
        expected_count = self._free_sizes()["record_count"]
        payload = self._conn.read_table(const.CMD_ATTLOG_RRQ)
        return parse_attendance_records(
            _strip_table_size_header(payload), expected_count
        )

    def clear_attendance(self, expected_count=None):
        """Clear the attendance log; returns how many records it held. With
        `expected_count`, nothing is cleared unless the log, re-read in this
        session, still holds exactly that many records. The device is
        locked between the re-read and the clear, so no punch can land in
        between."""
        self.disable_device()
        try:
            before = len(self.get_attendance())
            if expected_count is not None and before != expected_count:
                raise ZKLogChangedError(expected_count, before)
            self._command(const.CMD_CLEAR_ATTLOG, error="device refused to clear attendance log")
        finally:
            self.enable_device()
        return before

    def get_op_logs(self):
        """The operation log: admin actions, enrolments, menu access."""
        payload = self._conn.read_table(const.CMD_DB_RRQ, const.FCT_OPLOG)
        return parse_op_logs(_strip_table_size_header(payload))

    def clear_op_logs(self):
        self._command(const.CMD_CLEAR_OPLOG, error="device refused to clear the operation log")

    def clear_data(self, table=None):
        """Wipe device data. With no `table`, everything: users, templates,
        attendance and operation logs. Otherwise one table, by its FCT_*
        selector (e.g. const.FCT_USER, const.FCT_FINGERTMP)."""
        payload = bytes([table]) if table else b""
        self._command(const.CMD_CLEAR_DATA, payload, error="device refused to clear data")

    def clear_users(self):
        self.clear_data(const.FCT_USER)

    def clear_templates(self):
        self.clear_data(const.FCT_FINGERTMP)

    def clear_admins(self):
        """Demote every administrator to a normal user."""
        self._command(const.CMD_CLEAR_ADMIN, error="device refused to clear administrators")

    # -- users ----------------------------------------------------------------

    def get_users(self):
        expected_count = self._free_sizes()["user_count"]
        payload = self._conn.read_table(const.CMD_USERTEMP_RRQ, const.FCT_USER)
        return parse_user_records(_strip_table_size_header(payload), expected_count)

    def set_user(self, uid, user_id, name, privilege=0, password="", group_id="", card=0):
        record = pack_user_record(uid, user_id, name, privilege, password, group_id, card)
        self._command(const.CMD_USER_WRQ, record, error="device rejected user create/update")

    def _resolve_uid(self, user_id):
        for user in self.get_users():
            if user.user_id == str(user_id):
                return user.uid
        return None

    def delete_user(self, user_id=None, uid=None):
        """Delete a user by device slot (`uid`) or by `user_id`, which is
        resolved to its slot from the device's user list. Returns False
        when no such user is on the device."""
        if uid is None:
            uid = self._resolve_uid(user_id)
            if uid is None:
                return False
        self._command(
            const.CMD_DELETE_USER, struct.pack("<H", uid), error="device rejected user delete"
        )
        return True

    # -- biometrics -----------------------------------------------------------

    def get_templates(self):
        # a different table from get_users(): same size header, then the
        # variable-length template records
        payload = self._conn.read_table(const.CMD_DB_RRQ, const.FCT_FINGERTMP)
        return parse_templates(_strip_table_size_header(payload))

    def get_user_template(self, uid, finger):
        """[Finger] for one finger of one user, or [] when the device holds
        no template for it.

        The reply is the bare template, not a template-table record, padded
        with 6 zero bytes (a K40/ID returns the table record's size: the
        template plus room for the 6-byte header it leaves out). A finger
        with no template is refused with a non-OK code (4993 on that
        device)."""
        request = struct.pack("<HB", uid, finger)
        try:
            payload = self._conn.read_bulk(const.CMD_USERTEMP_RRQ, request)
        except ZKCommandError:
            return []
        if payload.endswith(_TEMPLATE_READ_PADDING):
            payload = payload[: -len(_TEMPLATE_READ_PADDING)]
        if not payload:
            return []
        return [Finger(uid=uid, fid=finger, valid=True, template=payload)]

    def save_user_template(self, user, fingers):
        """`fingers` are typically read from a different (source) device via
        get_templates(), so their `uid` reflects the source device's
        internal numbering. Every finger is re-stamped with `user.uid` --
        the target device's own uid for this user -- before upload; writing
        the source uid unchanged would silently attach the template to the
        wrong (or a nonexistent) user slot on the target."""
        for finger in fingers:
            remapped = Finger(uid=user.uid, fid=finger.fid, valid=finger.valid, template=finger.template)
            self._conn.write_bulk(pack_template(remapped))
        # Ask the device to reload its tables, as after any other write.
        # Firmware differs in whether a staged upload is stored; callers
        # read the templates back (get_user_template) to confirm.
        self.refresh_data()

    def delete_user_template(self, uid, fid):
        """Remove one template slot (a finger 0-9, or the face slot)."""
        self._command(
            const.CMD_DELETE_USERTEMP, struct.pack("<HB", uid, fid),
            error="device rejected template delete",
        )

    def get_user_face(self, uid):
        """The user's face template, or None if they have none."""
        faces = self.get_user_template(uid, const.FACE_TEMPLATE_FID)
        return faces[0] if faces else None

    def set_user_face(self, uid, template):
        self.save_user_template(
            DeviceUser(uid=uid, user_id="", name=""),
            [Finger(uid=uid, fid=const.FACE_TEMPLATE_FID, valid=True, template=template)],
        )

    def delete_user_face(self, uid):
        self.delete_user_template(uid, const.FACE_TEMPLATE_FID)

    # User photos and file upload have no public protocol description this
    # driver can be written from; guessing command codes that
    # write files onto a device risks damaging it.

    def get_user_pic(self, user_id):
        raise ZKUnsupportedError("user photos are not supported by this driver")

    def set_user_pic(self, user_id, data):
        raise ZKUnsupportedError("user photos are not supported by this driver")

    def delete_user_pic(self, user_id):
        raise ZKUnsupportedError("user photos are not supported by this driver")

    def send_file(self, file_name, data):
        raise ZKUnsupportedError("file upload is not supported by this driver")

    # -- capture: remote enrolment, verification, real-time events -------------

    def reg_event(self, flags):
        """Subscribe to real-time events (EF_* flags); 0 unsubscribes."""
        self._command(const.CMD_REG_EVENT, struct.pack("<I", flags), error="device refused event registration")

    def cancel_capture(self):
        self._command(const.CMD_CANCELCAPTURE, error="device refused to cancel capture")

    def verify_user(self):
        """Put the device into verification mode (waits for a finger)."""
        self._command(const.CMD_STARTVERIFY, error="device refused to start verification")

    def enroll_user(self, uid, fid=0, user_id=None, timeout=60):
        """Enrol finger `fid` for an existing user from Odoo: the device
        prompts them to place the finger (usually three times) and reports
        the result as an EF_ENROLLFINGER event. Returns the captured
        template, or raises ZKTimeoutError / ZKCommandError."""
        user_id = str(user_id if user_id is not None else uid)
        self.cancel_capture()
        payload = struct.pack("<24sbb", user_id.encode("latin-1")[:24], fid, 1)
        self._command(const.CMD_STARTENROLL, payload, error="device refused to start enrolment")
        self.reg_event(const.EF_ENROLLFINGER)
        try:
            deadline = time.monotonic() + timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ZKTimeoutError("no finger enrolled before the timeout")
                event = self._conn.recv_event(remaining)
                if not event or not event[0] & const.EF_ENROLLFINGER:
                    continue
                result = struct.unpack("<H", event[1][:2])[0] if len(event[1]) >= 2 else 1
                if result != 0:
                    raise ZKCommandError(
                        const.CMD_STARTENROLL, result, "device reported the enrolment failed"
                    )
                break
        finally:
            self.reg_event(0)
            self.cancel_capture()
        self.refresh_data()
        templates = self.get_user_template(uid, fid)
        return templates[0] if templates else None

    def live_capture(self, timeout=10):
        """Yield AttendanceRecords as people punch, in real time. Yields
        None every `timeout` seconds with no punch, so the caller can stop
        (just break out of the loop; the subscription is cleaned up)."""
        self.cancel_capture()
        self.verify_user()
        self.reg_event(const.EF_ATTLOG)
        try:
            while True:
                event = self._conn.recv_event(timeout)
                if event is None:
                    yield None
                    continue
                flag, payload = event
                if flag & const.EF_ATTLOG:
                    yield from parse_live_attendance(payload)
        finally:
            self.reg_event(0)
