"""ZKTeco / ZK standalone (pull) protocol client. Standard library only."""

__version__ = "1.0.0"

from .driver import ZkDriver
from .exceptions import (
    ZKAuthError,
    ZKCommandError,
    ZKError,
    ZKLogChangedError,
    ZKNetworkError,
    ZKProtocolError,
    ZKTimeoutError,
    ZKUnsupportedError,
)
from .fake import FakeDriver
from .parsers import AttendanceRecord, DeviceInfo, DeviceUser, Finger, OpLogRecord

__all__ = [
    "ZkDriver",
    "FakeDriver",
    "AttendanceRecord",
    "DeviceInfo",
    "DeviceUser",
    "Finger",
    "OpLogRecord",
    "ZKError",
    "ZKLogChangedError",
    "ZKNetworkError",
    "ZKTimeoutError",
    "ZKAuthError",
    "ZKCommandError",
    "ZKProtocolError",
    "ZKUnsupportedError",
]
