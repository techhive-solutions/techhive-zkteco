"""Fixed-width record decoders/encoders for attendance, user, and template
data, plus the device clock codec. Pure bytes-in/bytes-out so it can be unit
tested with synthesized fixtures, no device required.

Keeping the size-inference and layout choice isolated to this module means a
device family fix is a small, localized change.
"""

import struct
from dataclasses import dataclass
from datetime import datetime

from . import const
from .exceptions import ZKProtocolError


@dataclass
class DeviceInfo:
    serial: str = ""
    firmware: str = ""
    platform: str = ""
    device_name: str = ""
    user_count: int = 0
    record_count: int = 0
    record_capacity: int = 0
    fp_count: int = 0


@dataclass
class AttendanceRecord:
    uid: int
    user_id: str
    timestamp: datetime
    status: int
    punch: int

    @property
    def punch_type(self):
        return const.PUNCH_TYPE_MAP.get(self.punch, const.DEFAULT_PUNCH_TYPE)

    @property
    def verify_mode(self):
        return const.VERIFY_MODE_MAP.get(self.status, const.DEFAULT_VERIFY_MODE)


@dataclass
class DeviceUser:
    uid: int
    user_id: str
    name: str
    privilege: int = 0
    password: str = ""
    group_id: str = ""
    card: int = 0


@dataclass
class OpLogRecord:
    """One entry of the device's operation log (admin actions, enrolments,
    menu access). `params` are the operation's raw arguments."""

    operation: int
    admin_id: int
    timestamp: datetime
    params: tuple


@dataclass
class Finger:
    uid: int
    fid: int
    valid: bool
    template: bytes


def infer_record_size(total_bytes, candidate_sizes, expected_count=None):
    """Return the candidate record size that fits total_bytes.

    Several candidates can divide the same length evenly (80 bytes is two
    40-byte or five 16-byte records), so when more than one fits, the record
    count the device reports (`expected_count`) decides. An ambiguous payload
    with no count to settle it is refused rather than decoded with a guess.
    """
    if total_bytes == 0:
        return candidate_sizes[0]
    fits = [size for size in candidate_sizes if total_bytes % size == 0]
    if not fits:
        raise ZKProtocolError(
            f"unable to infer record size from {total_bytes} bytes "
            f"against candidates {candidate_sizes}"
        )
    if len(fits) == 1:
        return fits[0]
    if expected_count:
        matching = [size for size in fits if total_bytes // size == expected_count]
        if len(matching) == 1:
            return matching[0]
    raise ZKProtocolError(
        f"ambiguous record size for {total_bytes} bytes: candidates {fits} all "
        f"fit and the device-reported count ({expected_count}) matches none or several"
    )


def _cstr(raw):
    return raw.split(b"\x00", 1)[0].decode("latin-1") if raw else ""


def _to_cstr_bytes(value, width):
    raw = str(value if value is not None else "").encode("latin-1", errors="replace")
    return raw[:width].ljust(width, b"\x00")


# --- device clock: packed into a single 32-bit int -------------------------

def decode_device_clock(value):
    second = value % 60
    value //= 60
    minute = value % 60
    value //= 60
    hour = value % 24
    value //= 24
    day = value % 31 + 1
    value //= 31
    month = value % 12 + 1
    value //= 12
    year = value + 2000
    return datetime(year, month, day, hour, minute, second)


def encode_device_clock(dt):
    return (
        ((dt.year % 100) * 12 * 31 + (dt.month - 1) * 31 + dt.day - 1)
        * (24 * 60 * 60)
        + dt.hour * 3600
        + dt.minute * 60
        + dt.second
    )


# --- attendance records ------------------------------------------------------

_ATT_STRUCT_40 = struct.Struct("<H24sBIB8x")
_ATT_STRUCT_16 = struct.Struct("<IBIB6x")


def parse_attendance_records(payload, expected_count=None):
    size = infer_record_size(
        len(payload), const.ATTENDANCE_RECORD_SIZES, expected_count
    )
    records = []
    for offset in range(0, len(payload) - len(payload) % size, size):
        chunk = payload[offset : offset + size]
        if size == 40:
            uid, user_id_raw, status, ts_raw, punch = _ATT_STRUCT_40.unpack(chunk)
            user_id = _cstr(user_id_raw)
        else:
            user_id_int, status, ts_raw, punch = _ATT_STRUCT_16.unpack(chunk)
            uid = user_id_int
            user_id = str(user_id_int)
        try:
            timestamp = decode_device_clock(ts_raw)
        except ValueError:
            # An impossible date (e.g. 30 February) on one record must not
            # block every later pull of the device.
            continue
        records.append(
            AttendanceRecord(
                uid=uid,
                user_id=user_id,
                timestamp=timestamp,
                status=status,
                punch=punch,
            )
        )
    return records


def pack_attendance_record(record):
    """Inverse of parse_attendance_records, one record at a time. Used only
    by tests to build synthesized fixtures."""
    ts = encode_device_clock(record.timestamp)
    return _ATT_STRUCT_40.pack(
        record.uid,
        _to_cstr_bytes(record.user_id, 24),
        record.status,
        ts,
        record.punch,
    )


# --- user records -------------------------------------------------------------

# 72-byte layout, as a K40/ID (ZLM60_TFT, Ver 6.60 Sep 19 2019) stores it:
#   0 uid H | 2 privilege B | 3 password 8s | 11 name 24s | 35 card I |
#   39 group B | 40-41 zero | 42 flag B | 43-47 zero | 48 user_id 24s
# The group is a number (1 on every user of that device), not text. Byte 42
# is 1 on every user too; its meaning is unknown, so it's written as the
# device writes it.
_USER_STRUCT_72 = struct.Struct("<HB8s24sIB2xB5x24s")
_USER_STRUCT_28 = struct.Struct("<HB8s8s9s")
_USER_BYTE_42_AS_DEVICE_WRITES = 1


def parse_user_records(payload, expected_count=None):
    size = infer_record_size(len(payload), const.USER_RECORD_SIZES, expected_count)
    users = []
    for offset in range(0, len(payload) - len(payload) % size, size):
        chunk = payload[offset : offset + size]
        if size == 72:
            (
                uid, privilege, password_raw, name_raw, card, group, _flag, user_id_raw,
            ) = _USER_STRUCT_72.unpack(chunk)
            group_id = str(group)
            user_id = _cstr(user_id_raw)
        else:
            uid, privilege, password_raw, name_raw, user_id_raw = (
                _USER_STRUCT_28.unpack(chunk)
            )
            card, group_id = 0, ""
            user_id = _cstr(user_id_raw) or str(uid)
        users.append(
            DeviceUser(
                uid=uid,
                user_id=user_id,
                name=_cstr(name_raw),
                privilege=privilege,
                password=_cstr(password_raw),
                group_id=group_id,
                card=card,
            )
        )
    return users


def pack_user_record(uid, user_id, name, privilege=0, password="", group_id="", card=0):
    group = str(group_id).strip() if group_id not in (None, "") else "1"
    if not group.isdigit() or int(group) > 255:
        raise ValueError(f"device group must be 0-255, got {group_id!r}")
    return _USER_STRUCT_72.pack(
        int(uid),
        int(privilege or 0),
        _to_cstr_bytes(password, 8),
        _to_cstr_bytes(name, 24),
        int(card or 0),
        int(group),
        _USER_BYTE_42_AS_DEVICE_WRITES,
        _to_cstr_bytes(user_id, 24),
    )


# --- fingerprint templates: variable-length, self-delimiting -----------------

# Each record in the template table: size H (the whole record, this header
# included) | uid H | fid B | valid B, then the template bytes.
_TEMPLATE_HEADER = struct.Struct("<HHBB")


def parse_templates(payload):
    fingers = []
    offset = 0
    while offset + _TEMPLATE_HEADER.size <= len(payload):
        size, uid, fid, valid = _TEMPLATE_HEADER.unpack_from(payload, offset)
        if size < _TEMPLATE_HEADER.size or offset + size > len(payload):
            raise ZKProtocolError(
                f"template record at offset {offset} claims {size} bytes; "
                f"{len(payload) - offset} remain"
            )
        template = payload[offset + _TEMPLATE_HEADER.size : offset + size]
        offset += size
        fingers.append(Finger(uid=uid, fid=fid, valid=bool(valid), template=template))
    return fingers


def pack_template(finger):
    return (
        _TEMPLATE_HEADER.pack(
            _TEMPLATE_HEADER.size + len(finger.template),
            finger.uid,
            finger.fid,
            1 if finger.valid else 0,
        )
        + finger.template
    )


# --- device options (~SerialNumber,~DeviceName,... key=value replies) -------

def parse_options_reply(payload):
    text = payload.split(b"\x00", 1)[0].decode("latin-1", errors="replace")
    options = {}
    for pair in text.split(","):
        if "=" in pair:
            key, _, value = pair.partition("=")
            options[key.strip()] = value.strip()
    return options


def parse_free_sizes(payload):
    """Parse the CMD_GET_FREE_SIZES counters block: little-endian 32-bit
    counters. A full block (20+ counters) follows the documented layout:
    counts at 4/6/8, capacities at 14-16, remaining space at 17-19, faces
    at 20/22 when present. Shorter blocks from older firmware fall back to
    a provisional first-fields reading -- see module docstring."""
    count = len(payload) // 4
    values = struct.unpack(f"<{count}I", payload[: count * 4]) if count else ()

    def at(index):
        return values[index] if count > index else 0

    if count >= 20:
        return {
            "user_count": at(4),
            "fp_count": at(6),
            "record_count": at(8),
            "fp_capacity": at(14),
            "user_capacity": at(15),
            "record_capacity": at(16),
            "fp_available": at(17),
            "user_available": at(18),
            "record_available": at(19),
            "face_count": at(20),
            "face_capacity": at(22),
        }
    return {
        "user_count": at(0),
        "fp_count": at(1),
        "record_count": at(2),
        "record_capacity": values[-1] if count > 3 else 0,
    }


# --- operation log -------------------------------------------------------------

_OPLOG_STRUCT = struct.Struct("<HHI4H")


def parse_op_logs(payload):
    """Fixed 16-byte operation-log records (provisional layout)."""
    size = _OPLOG_STRUCT.size
    records = []
    for offset in range(0, len(payload) - len(payload) % size, size):
        operation, admin_id, ts_raw, *params = _OPLOG_STRUCT.unpack_from(payload, offset)
        try:
            timestamp = decode_device_clock(ts_raw)
        except ValueError:
            continue
        records.append(
            OpLogRecord(
                operation=operation,
                admin_id=admin_id,
                timestamp=timestamp,
                params=tuple(params),
            )
        )
    return records


# --- real-time attendance events -------------------------------------------

def _event_clock(raw):
    year, month, day, hour, minute, second = raw
    return datetime(2000 + year, month, day, hour, minute, second)


def parse_live_attendance(payload):
    """Decode an EF_ATTLOG event payload into AttendanceRecords. Newer
    firmware sends 24-byte user ids (32/36/52-byte events), older firmware
    a 2-byte numeric id (10/12/14-byte events); each carries a verify
    status, a punch state and a 6-byte y/m/d/h/m/s clock. Provisional
    layout, like the rest of this module."""
    records = []
    if len(payload) >= 32:
        step = 52 if len(payload) % 52 == 0 else 36 if len(payload) % 36 == 0 else 32
        for offset in range(0, len(payload) - step + 1, step):
            user_id_raw, status, punch, clock = struct.unpack_from("<24sBB6s", payload, offset)
            user_id = _cstr(user_id_raw)
            records.append(
                AttendanceRecord(
                    uid=int(user_id) if user_id.isdigit() else 0,
                    user_id=user_id,
                    timestamp=_event_clock(clock),
                    status=status,
                    punch=punch,
                )
            )
    elif len(payload) >= 10:
        uid, status, punch, clock = struct.unpack_from("<HBB6s", payload)
        records.append(
            AttendanceRecord(
                uid=uid,
                user_id=str(uid),
                timestamp=_event_clock(clock),
                status=status,
                punch=punch,
            )
        )
    return records
