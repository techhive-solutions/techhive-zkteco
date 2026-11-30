"""Header pack/unpack, checksum, and TCP/UDP framing.

No socket I/O lives here -- see connection.py. This module is pure bytes-in,
bytes-out so it can be unit-tested without a device.
"""

import struct

from . import const
from .exceptions import ZKProtocolError


def checksum16(data):
    """16-bit one's-complement checksum with carry fold, computed over
    16-bit little-endian words. An odd trailing byte is padded with a zero
    high byte before summing."""
    if len(data) % 2:
        data = data + b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        word = data[i] | (data[i + 1] << 8)
        total += word
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def pack_header(command, session_id, reply_id, payload=b""):
    """Build the 8-byte command header + payload. The checksum is computed
    over the header (with a zeroed checksum field) plus payload, then
    patched back into the header before returning."""
    header = struct.pack(const.HEADER_FORMAT, command, 0, session_id, reply_id)
    chk = checksum16(header + payload)
    header = struct.pack(const.HEADER_FORMAT, command, chk, session_id, reply_id)
    return header + payload


def unpack_header(packet):
    if len(packet) < const.HEADER_SIZE:
        raise ZKProtocolError(f"packet too short: {len(packet)} bytes")
    command, _chk, session_id, reply_id = struct.unpack(
        const.HEADER_FORMAT, packet[: const.HEADER_SIZE]
    )
    payload = packet[const.HEADER_SIZE :]
    return command, session_id, reply_id, payload


class Framer:
    """Wraps a command+payload packet for the wire, and knows how to read
    the length prefix back off a TCP stream. UDP has no framing beyond the
    bare header+payload datagram."""

    def __init__(self, protocol="tcp"):
        if protocol not in ("tcp", "udp"):
            raise ValueError(f"unknown protocol {protocol!r}")
        self.protocol = protocol

    def frame(self, packet):
        if self.protocol == "udp":
            return packet
        length = struct.pack(const.TCP_LENGTH_FORMAT, len(packet))
        return const.TCP_HEADER_MAGIC + length + packet

    def prefix_size(self):
        """Bytes to read before the payload length is known (TCP only)."""
        if self.protocol == "udp":
            return 0
        return len(const.TCP_HEADER_MAGIC) + const.TCP_LENGTH_SIZE

    def parse_length(self, prefix):
        if self.protocol == "udp":
            raise ZKProtocolError("UDP framing has no length prefix to parse")
        magic = prefix[: len(const.TCP_HEADER_MAGIC)]
        if magic != const.TCP_HEADER_MAGIC:
            raise ZKProtocolError(f"unexpected TCP frame magic {magic!r}")
        (length,) = struct.unpack(
            const.TCP_LENGTH_FORMAT, prefix[len(const.TCP_HEADER_MAGIC) :]
        )
        return length
