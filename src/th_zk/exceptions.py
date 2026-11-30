class ZKError(Exception):
    """Base error for every failure raised by libs.th_zk. The Odoo layer
    never sees a bare socket.error or struct.error escape this package."""


class ZKNetworkError(ZKError):
    """Socket-level failure: connection refused, host unreachable, reset."""


class ZKTimeoutError(ZKNetworkError):
    """The device did not respond within the configured timeout."""


class ZKAuthError(ZKError):
    """The device rejected the comm-key handshake."""


class ZKCommandError(ZKError):
    """The device replied with a non-OK reply code for a given command."""

    def __init__(self, command, reply_code, message=None):
        self.command = command
        self.reply_code = reply_code
        super().__init__(
            message or f"command {command} failed with reply code {reply_code}"
        )


class ZKProtocolError(ZKError):
    """A reply could not be parsed: bad checksum, truncated payload,
    unexpected framing, or a record layout that doesn't divide evenly."""


class ZKUnsupportedError(ZKError):
    """The requested operation is not supported by this device/firmware."""


class ZKLogChangedError(ZKError):
    """The attendance log no longer holds the records the caller expected,
    so it was left uncleared: punches recorded since the caller's last read
    would otherwise be destroyed unsynced."""

    def __init__(self, expected_count, actual_count):
        self.expected_count = expected_count
        self.actual_count = actual_count
        super().__init__(
            f"the device log now holds {actual_count} record(s), not the "
            f"{expected_count} just pulled; it was not cleared. Pull again and retry."
        )
