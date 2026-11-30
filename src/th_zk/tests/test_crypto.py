"""Comm-key handshake: the CMD_AUTH payload and when connect() sends it.
Plain unittest."""

import socket
import unittest
from unittest import mock

from .. import const
from ..connection import Connection
from ..crypto import scramble_commkey
from ..exceptions import ZKAuthError


class ScrambleCommkeyTests(unittest.TestCase):
    # Vectors worked by hand from the handshake steps: bit-reverse the key,
    # add the session id, XOR with "ZKSO", swap the 16-bit halves, mix in
    # the ticks byte (50 = 0x32).

    def test_zero_key_zero_session(self):
        # 00 00 00 00 ^ ZKSO = 5A 4B 53 4F -> swap -> 53 4F 5A 4B -> ticks
        self.assertEqual(scramble_commkey(0, 0), bytes.fromhex("617d3279"))

    def test_key_one_is_bit_reversed_and_added_to_the_session(self):
        # 1 reversed = 0x80000000; + 0x1234 = 0x80001234 -> 34 12 00 80
        # ^ ZKSO = 6E 59 53 CF -> swap -> 53 CF 6E 59 -> ticks
        self.assertEqual(scramble_commkey(1, 0x1234), bytes.fromhex("61fd326b"))

    def test_session_id_is_added_not_xored(self):
        # 0x80000000 + 0x80000000 wraps to 0: same as key 0, session 0.
        self.assertEqual(scramble_commkey(1, 0x80000000), scramble_commkey(0, 0))

    def test_matches_a_k40_handshake(self):
        # K40/ID (ZLM60_TFT, Ver 6.60 Sep 19 2019), comm key 0: the device
        # opened session 32787 and accepted this CMD_AUTH payload (2000)
        self.assertEqual(scramble_commkey(0, 32787), bytes.fromhex("617d32f9"))

    def test_third_byte_is_the_ticks_value(self):
        for key in (0, 1, 123456, 999999):
            self.assertEqual(scramble_commkey(key, 0xBEEF)[2], 50)


class AuthHandshakeTests(unittest.TestCase):
    def _connect(self, replies, password=0):
        conn = Connection("192.0.2.1", 4370, password=password, omit_ping=True)
        sent = []

        def send_command(command, payload=b"", expect_reply=True):
            sent.append((command, payload))
            reply, session_id = replies.pop(0)
            return reply, session_id, 0, b""

        with mock.patch.object(Connection, "_open_socket", return_value=mock.Mock(spec=socket.socket)), \
                mock.patch.object(conn, "send_command", side_effect=send_command):
            conn.connect()
        return conn, sent

    def test_zero_key_is_still_sent_when_the_device_asks(self):
        # A K40/ID with comm key 0 answers CMD_CONNECT with CMD_ACK_UNAUTH
        # and accepts the scrambled 0 key.
        _conn, sent = self._connect(
            [(const.CMD_ACK_UNAUTH, 32787), (const.CMD_ACK_OK, 32787)]
        )
        self.assertEqual(sent[1], (const.CMD_AUTH, bytes.fromhex("617d32f9")))

    def test_no_auth_when_the_device_does_not_ask(self):
        _conn, sent = self._connect([(const.CMD_ACK_OK, 7)], password=1)
        self.assertEqual([command for command, _ in sent], [const.CMD_CONNECT])

    def test_rejected_key_raises_auth_error(self):
        with self.assertRaises(ZKAuthError):
            self._connect(
                [(const.CMD_ACK_UNAUTH, 9), (const.CMD_ACK_UNAUTH, 9)], password=1
            )


if __name__ == "__main__":
    unittest.main()
