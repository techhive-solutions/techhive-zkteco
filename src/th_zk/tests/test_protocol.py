"""Plain unittest, no Odoo required -- run with:
    python -m unittest discover -s th_biometric_attendance/libs/th_zk/tests
"""

import struct
import unittest

from .. import const
from ..exceptions import ZKProtocolError
from ..protocol import Framer, checksum16, pack_header, unpack_header


class ChecksumTests(unittest.TestCase):
    def test_checksum_is_16_bit(self):
        chk = checksum16(b"hello world")
        self.assertGreaterEqual(chk, 0)
        self.assertLessEqual(chk, 0xFFFF)

    def test_checksum_handles_odd_length(self):
        # must not raise on an odd-length payload
        checksum16(b"odd")

    def test_checksum_is_deterministic(self):
        self.assertEqual(checksum16(b"abc"), checksum16(b"abc"))
        self.assertNotEqual(checksum16(b"abc"), checksum16(b"abd"))


class HeaderRoundTripTests(unittest.TestCase):
    def test_pack_unpack_round_trip(self):
        packet = pack_header(const.CMD_CONNECT, session_id=42, reply_id=7, payload=b"payload")
        command, session_id, reply_id, payload = unpack_header(packet)
        self.assertEqual(command, const.CMD_CONNECT)
        self.assertEqual(session_id, 42)
        self.assertEqual(reply_id, 7)
        self.assertEqual(payload, b"payload")

    def test_round_trip_with_empty_payload(self):
        packet = pack_header(const.CMD_EXIT, 1, 1, b"")
        command, _session_id, _reply_id, payload = unpack_header(packet)
        self.assertEqual(command, const.CMD_EXIT)
        self.assertEqual(payload, b"")

    def test_unpack_rejects_short_packet(self):
        with self.assertRaises(ZKProtocolError):
            unpack_header(b"\x00\x01")

    def test_tampered_payload_invalidates_checksum(self):
        packet = pack_header(const.CMD_CONNECT, 1, 1, b"payload")
        _command, _chk, session_id, reply_id = struct.unpack(
            const.HEADER_FORMAT, packet[: const.HEADER_SIZE]
        )
        tampered = bytearray(packet)
        tampered[-1] ^= 0xFF
        # unpack_header doesn't itself validate the checksum (there is no
        # transport to reject a bad packet in a pure bytes-in/bytes-out
        # test); recomputing it here proves tampering is detectable by
        # whichever layer chooses to check it.
        zeroed_header = struct.pack(const.HEADER_FORMAT, const.CMD_CONNECT, 0, session_id, reply_id)
        original_checksum = checksum16(zeroed_header + b"payload")
        tampered_checksum = checksum16(zeroed_header + bytes(tampered[const.HEADER_SIZE :]))
        self.assertNotEqual(original_checksum, tampered_checksum)


class FramerTests(unittest.TestCase):
    def test_udp_framing_is_identity(self):
        framer = Framer("udp")
        packet = b"\x01\x02\x03"
        self.assertEqual(framer.frame(packet), packet)

    def test_tcp_framing_round_trip(self):
        framer = Framer("tcp")
        packet = pack_header(const.CMD_CONNECT, 1, 1, b"hello")
        framed = framer.frame(packet)
        prefix = framed[: framer.prefix_size()]
        length = framer.parse_length(prefix)
        self.assertEqual(length, len(packet))
        self.assertEqual(framed[framer.prefix_size() :], packet)

    def test_tcp_framing_rejects_bad_magic(self):
        framer = Framer("tcp")
        with self.assertRaises(ZKProtocolError):
            framer.parse_length(b"\x00\x00\x00\x00\x05\x00\x00\x00")

    def test_unknown_protocol_rejected(self):
        with self.assertRaises(ValueError):
            Framer("carrier-pigeon")


if __name__ == "__main__":
    unittest.main()
