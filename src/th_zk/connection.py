"""Socket lifecycle and the raw command/reply exchange for one device
session. No Odoo/ORM knowledge lives here -- see driver.py for orchestration.
"""

import socket
import struct

from . import const
from . import protocol as wire
from .crypto import scramble_commkey
from .exceptions import (
    ZKAuthError,
    ZKCommandError,
    ZKNetworkError,
    ZKProtocolError,
    ZKTimeoutError,
)


class Connection:
    def __init__(
        self, host, port, timeout=30, password=0, protocol="tcp", omit_ping=False
    ):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.password = int(password or 0)
        self.protocol = protocol
        self.omit_ping = omit_ping
        self._framer = wire.Framer(protocol)
        self._sock = None
        self.session_id = 0
        self._reply_id = 0

    # -- lifecycle ------------------------------------------------------

    def connect(self):
        if not self.omit_ping and self.protocol == "tcp":
            self._preflight_check()
        self._sock = self._open_socket()
        self.session_id = 0
        self._reply_id = 0
        try:
            command, session_id, _reply_id, _payload = self.send_command(
                const.CMD_CONNECT, b""
            )
            self.session_id = session_id
            if command == const.CMD_ACK_UNAUTH:
                self._authenticate()
            elif command not in const.OK_REPLY_CODES:
                raise ZKCommandError(
                    const.CMD_CONNECT, command, "device refused connection"
                )
        except Exception:
            self.disconnect()
            raise
        return self

    def disconnect(self):
        if self._sock is None:
            return
        try:
            self.send_command(const.CMD_EXIT, b"", expect_reply=False)
        except Exception:
            pass
        finally:
            try:
                self._sock.close()
            finally:
                self._sock = None

    def _preflight_check(self):
        try:
            probe = socket.create_connection(
                (self.host, self.port), timeout=min(self.timeout, 5)
            )
            probe.close()
        except OSError as exc:
            raise ZKNetworkError(
                f"pre-flight check failed for {self.host}:{self.port}: {exc}"
            ) from exc

    def _open_socket(self):
        socktype = socket.SOCK_STREAM if self.protocol == "tcp" else socket.SOCK_DGRAM
        try:
            sock = socket.socket(socket.AF_INET, socktype)
            sock.settimeout(self.timeout)
            sock.connect((self.host, self.port))
            return sock
        except socket.timeout as exc:
            raise ZKTimeoutError(
                f"timed out connecting to {self.host}:{self.port}"
            ) from exc
        except OSError as exc:
            raise ZKNetworkError(
                f"unable to connect to {self.host}:{self.port}: {exc}"
            ) from exc

    def _authenticate(self):
        payload = scramble_commkey(self.password, self.session_id)
        command, _session_id, _reply_id, _payload = self.send_command(
            const.CMD_AUTH, payload
        )
        if command not in const.OK_REPLY_CODES:
            raise ZKAuthError(f"device rejected comm-key handshake (reply {command})")

    # -- raw command exchange --------------------------------------------

    def _next_reply_id(self):
        self._reply_id = (self._reply_id + 1) % const.USHRT_MAX
        return self._reply_id

    def send_command(self, command, payload, expect_reply=True):
        if self._sock is None:
            raise ZKNetworkError("not connected")
        packet = wire.pack_header(
            command, self.session_id, self._next_reply_id(), payload
        )
        framed = self._framer.frame(packet)
        try:
            self._sock.sendall(framed)
            if not expect_reply:
                return command, self.session_id, self._reply_id, b""
            raw = self._recv_frame()
        except socket.timeout as exc:
            raise ZKTimeoutError(
                f"timed out waiting for reply to command {command}"
            ) from exc
        except OSError as exc:
            raise ZKNetworkError(
                f"socket error during command {command}: {exc}"
            ) from exc
        return wire.unpack_header(raw)

    def _recv_frame(self):
        if self.protocol == "udp":
            return self._sock.recv(65536)
        prefix = self._recv_exact(self._framer.prefix_size())
        length = self._framer.parse_length(prefix)
        return self._recv_exact(length)

    def _recv_exact(self, size):
        chunks = []
        remaining = size
        while remaining > 0:
            chunk = self._sock.recv(remaining)
            if not chunk:
                raise ZKNetworkError("connection closed by device while reading reply")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    # -- bulk data (attendance log, user list, templates) -----------------

    def read_bulk(self, request_command, request_payload=b""):
        """Issue a bulk-data request and return the concatenated payload,
        handling both bulk-transfer variants this device family uses across
        firmware generations (CMD_PREPARE_DATA/CMD_DATA, and CMD_DATA_RDY)."""
        command, _session_id, _reply_id, payload = self.send_command(
            request_command, request_payload
        )
        if command == const.CMD_ACK_DATA:
            return payload
        if command == const.CMD_ACK_OK and not payload:
            return b""
        if command in (const.CMD_PREPARE_DATA, const.CMD_DATA_RDY):
            return self._read_chunked(payload)
        raise ZKCommandError(
            request_command, command, "unexpected reply to bulk-data request"
        )

    def read_buffered(self, request_command, fct=0, ext=0):
        """Read a table through the device-side buffer: CMD_PREPARE_BUFFER
        names the table (the read command plus its FCT selector), the device
        replies with the staged size, and CMD_READ_BUFFER fetches it in
        windows of at most MAX_BUFFER_CHUNK bytes. A small table may come
        back inline with the first reply."""
        request = struct.pack("<bhii", 1, request_command, fct, ext)
        command, _session_id, _reply_id, payload = self.send_command(
            const.CMD_PREPARE_BUFFER, request
        )
        if command == const.CMD_DATA:
            return payload
        if command not in const.OK_REPLY_CODES:
            raise ZKCommandError(
                const.CMD_PREPARE_BUFFER, command, "device refused to stage the table"
            )
        if len(payload) < 5:
            raise ZKProtocolError("buffer reply too short for a size field")
        (total_size,) = struct.unpack("<I", payload[1:5])
        chunks = []
        offset = 0
        while offset < total_size:
            window = min(const.MAX_BUFFER_CHUNK, total_size - offset)
            chunks.append(self._read_buffer_window(offset, window))
            offset += window
        self.send_command(const.CMD_FREE_DATA, b"")
        return b"".join(chunks)[:total_size]

    def _read_buffer_window(self, offset, size):
        command, _session_id, _reply_id, payload = self.send_command(
            const.CMD_READ_BUFFER, struct.pack("<ii", offset, size)
        )
        if command == const.CMD_DATA:
            return payload
        if command == const.CMD_PREPARE_DATA:
            return self._read_chunked(payload)
        raise ZKCommandError(
            const.CMD_READ_BUFFER, command, "unexpected reply to a buffer read"
        )

    def read_table(self, request_command, fct=0):
        """Read a whole table. Firmware generations disagree on how: older
        units answer the read command directly, newer ones only through the
        device-side buffer. Try the direct read, fall back to the buffer."""
        direct_payload = bytes([fct]) if fct else b""
        try:
            return self.read_bulk(request_command, direct_payload)
        except (ZKCommandError, ZKProtocolError):
            return self.read_buffered(request_command, fct)

    # -- real-time events ---------------------------------------------------

    def recv_event(self, timeout):
        """Wait up to `timeout` seconds for one pushed CMD_REG_EVENT packet,
        acknowledge it, and return (event_flag, payload); None on timeout.
        Packets that aren't events are dropped."""
        previous = self._sock.gettimeout()
        self._sock.settimeout(timeout)
        try:
            raw = self._recv_frame()
        except socket.timeout:
            return None
        except OSError as exc:
            raise ZKNetworkError(f"socket error while waiting for an event: {exc}") from exc
        finally:
            self._sock.settimeout(previous)
        command, event_flag, reply_id, payload = wire.unpack_header(raw)
        if command != const.CMD_REG_EVENT:
            return None
        self._send_ack(reply_id)
        return event_flag, payload

    def _send_ack(self, reply_id):
        packet = wire.pack_header(const.CMD_ACK_OK, self.session_id, reply_id, b"")
        try:
            self._sock.sendall(self._framer.frame(packet))
        except OSError as exc:
            raise ZKNetworkError(f"socket error acknowledging an event: {exc}") from exc

    def _read_chunked(self, size_payload):
        if len(size_payload) < 4:
            raise ZKProtocolError("bulk-data reply too short for a size field")
        (total_size,) = struct.unpack("<I", size_payload[:4])
        chunks = []
        received = 0
        try:
            while received < total_size:
                raw = self._recv_frame()
                command, _session_id, _reply_id, chunk_payload = wire.unpack_header(raw)
                if command != const.CMD_DATA:
                    raise ZKCommandError(const.CMD_DATA, command, "expected CMD_DATA chunk")
                chunks.append(chunk_payload)
                received += len(chunk_payload)
        except socket.timeout as exc:
            raise ZKTimeoutError("timed out reading bulk data") from exc
        except OSError as exc:
            raise ZKNetworkError(f"socket error reading bulk data: {exc}") from exc
        try:
            raw = self._recv_frame()
            wire.unpack_header(raw)
        except (ZKNetworkError, ZKTimeoutError, ZKProtocolError, socket.timeout, OSError):
            pass
        return b"".join(chunks)[:total_size]

    def write_bulk(self, payload, chunk_size=1024):
        command, _session_id, _reply_id, _payload = self.send_command(
            const.CMD_PREPARE_DATA, struct.pack("<I", len(payload))
        )
        if command not in const.OK_REPLY_CODES:
            raise ZKCommandError(
                const.CMD_PREPARE_DATA, command, "device refused prepared write"
            )
        for offset in range(0, len(payload), chunk_size):
            chunk = payload[offset : offset + chunk_size]
            command, _session_id, _reply_id, _payload = self.send_command(
                const.CMD_DATA, chunk
            )
            if command not in const.OK_REPLY_CODES:
                raise ZKCommandError(
                    const.CMD_DATA, command, "device rejected a data chunk"
                )
        command, _session_id, _reply_id, _payload = self.send_command(
            const.CMD_FREE_DATA, b""
        )
        if command not in const.OK_REPLY_CODES:
            raise ZKCommandError(
                const.CMD_FREE_DATA, command, "device did not confirm write completion"
            )
