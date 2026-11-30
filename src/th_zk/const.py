"""Wire-protocol constants for the ZK/ZKTeco device family."""

import struct

USHRT_MAX = 65535

HEADER_FORMAT = "<4H"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)

# TCP framing: every TCP packet is prefixed with a 4-byte magic + a 4-byte
# little-endian length of the command header + payload that follows. UDP
# has no such prefix; the header + payload is sent as a single datagram.
TCP_HEADER_MAGIC = b"\x50\x50\x82\x7d"
TCP_LENGTH_FORMAT = "<I"
TCP_LENGTH_SIZE = struct.calcsize(TCP_LENGTH_FORMAT)

# Command codes
CMD_CONNECT = 1000
CMD_EXIT = 1001
CMD_ENABLE_DEVICE = 1002
CMD_DISABLE_DEVICE = 1003
CMD_RESTART = 1004
CMD_POWEROFF = 1005
CMD_REFRESHDATA = 1013
CMD_REFRESHOPTION = 1014
CMD_TESTVOICE = 1017
CMD_GET_VERSION = 1100
CMD_AUTH = 1102
CMD_PREPARE_DATA = 1500
CMD_DATA = 1501
CMD_FREE_DATA = 1502
CMD_DATA_WRRQ = 1503
CMD_DATA_RDY = 1504
# Buffered table reads: CMD_PREPARE_BUFFER stages a table on the device,
# CMD_READ_BUFFER then fetches it in (offset, size) windows.
CMD_PREPARE_BUFFER = CMD_DATA_WRRQ
CMD_READ_BUFFER = CMD_DATA_RDY
CMD_DB_RRQ = 7
CMD_USER_WRQ = 8
CMD_USERTEMP_RRQ = 9
CMD_USERTEMP_WRQ = 10
CMD_OPTIONS_RRQ = 11
CMD_OPTIONS_WRQ = 12
CMD_ATTLOG_RRQ = 13
CMD_CLEAR_DATA = 14
CMD_CLEAR_ATTLOG = 15
CMD_DELETE_USER = 18
CMD_DELETE_USERTEMP = 19
CMD_CLEAR_ADMIN = 20
CMD_TZ_RRQ = 27
CMD_TZ_WRQ = 28
CMD_UNLOCK = 31
CMD_CLEAR_OPLOG = 33
CMD_GET_FREE_SIZES = 50
CMD_STARTVERIFY = 60
CMD_STARTENROLL = 61
CMD_CANCELCAPTURE = 62
CMD_STATE_RRQ = 64
CMD_GET_TIME = 201
CMD_SET_TIME = 202
CMD_REG_EVENT = 500

# Largest window a single CMD_READ_BUFFER request asks for.
MAX_BUFFER_CHUNK = 0xFFC0

# Real-time event flags for CMD_REG_EVENT. A device pushes a CMD_REG_EVENT
# packet whose session-id field carries the flag of the event that fired.
EF_ATTLOG = 1
EF_FINGER = 2
EF_ENROLLUSER = 4
EF_ENROLLFINGER = 8
EF_BUTTON = 16
EF_UNLOCK = 32
EF_VERIFY = 128
EF_FPFTR = 256
EF_ALARM = 512

# Template slot that holds a user's face template on face-capable devices;
# fingerprints use slots 0-9.
FACE_TEMPLATE_FID = 50

# Table selectors (FCT_*) sent as the one-byte payload of a table read:
# CMD_USERTEMP_RRQ + FCT_USER reads the user table, CMD_DB_RRQ +
# FCT_FINGERTMP the fingerprint templates.
FCT_ATTLOG = 1
FCT_FINGERTMP = 2
FCT_OPLOG = 4
FCT_USER = 5

# Named device options (CMD_OPTIONS_RRQ keys). Any other key can still be
# read or written through ZkDriver.get_option() / set_option().
OPT_SERIAL = "~SerialNumber"
OPT_DEVICE_NAME = "~DeviceName"
OPT_PLATFORM = "~Platform"
OPT_FP_VERSION = "~ZKFPVersion"
OPT_FACE_VERSION = "ZKFaceVersion"
OPT_FACE_FUN_ON = "FaceFunOn"
OPT_EXTEND_FMT = "~ExtendFmt"
OPT_USER_EXTEND_FMT = "~UserExtFmt"
OPT_COMPAT_OLD_FIRMWARE = "CompatOldFirmware"
OPT_PIN_WIDTH = "~PIN2Width"
OPT_MAC = "MAC"
OPT_IP = "IPAddress"
OPT_NETMASK = "NetMask"
OPT_GATEWAY = "GATEIPAddress"
OPT_SDK_BUILD = "SDKBuild"
OPT_DST_ON = "DaylightSavingTimeOn"
OPT_DST_START = "DaylightSavingTime"
OPT_DST_END = "StandardTime"

# Reply codes
CMD_ACK_OK = 2000
CMD_ACK_ERROR = 2001
CMD_ACK_DATA = 2002
CMD_ACK_RETRY = 2003
CMD_ACK_REPEAT = 2004
CMD_ACK_UNAUTH = 2005
# reply to a command the firmware doesn't know (seen for CMD_STATE_RRQ on a K40/ID)
CMD_ACK_UNKNOWN = 0xFFFF

OK_REPLY_CODES = frozenset({CMD_ACK_OK, CMD_ACK_DATA})

# Devices in this family disagree on fixed-record width across firmware
# generations. infer_record_size() (parsers.py) picks whichever candidate
# evenly divides the payload length, so a device-family fix is one line.
ATTENDANCE_RECORD_SIZES = (40, 16)
USER_RECORD_SIZES = (72, 28)

# Punch-state / verify-mode decode maps. Firmware families disagree on how
# consistently these bytes are populated -- see th-biometric-attendance.md
# §10 Risks, "device firmware variance". Pairing strategy 1 (device punch
# state) depends on these; strategies 2/3 exist as escapes when they don't.
PUNCH_TYPE_MAP = {
    0: "check_in",
    1: "check_out",
    2: "overtime_in",
    3: "overtime_out",
    4: "check_in",
    5: "check_out",
}
DEFAULT_PUNCH_TYPE = "unknown"

VERIFY_MODE_MAP = {
    0: "password",
    1: "fingerprint",
    2: "card",
    3: "fingerprint",
    4: "fingerprint",
    15: "face",
    25: "palm",
}
DEFAULT_VERIFY_MODE = "unknown"
