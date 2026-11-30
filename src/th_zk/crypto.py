"""Comm-key scrambling for the CMD_AUTH handshake.

When CMD_CONNECT is answered with CMD_ACK_UNAUTH the device wants the
comm key, folded together with the session id, before it accepts any
other command. Firmware asks for it even when the comm key is 0.
"""

import struct

# Byte mask and "ticks" value the handshake is built with.
_MASK = b"ZKSO"
_TICKS = 50


def scramble_commkey(password, session_id, ticks=_TICKS):
    """Scramble a numeric comm-key password together with the session id
    into the 4-byte payload sent as CMD_AUTH."""
    # Bit-reverse the 32-bit password.
    key = 0
    for i in range(32):
        key = (key << 1) | (1 if password & (1 << i) else 0)
    key = (key + session_id) & 0xFFFFFFFF
    raw = bytes(b ^ m for b, m in zip(struct.pack("<I", key), _MASK))
    # Swap the two 16-bit halves.
    low, high = struct.unpack("<HH", raw)
    raw = struct.pack("<HH", high, low)
    t = ticks & 0xFF
    return bytes((raw[0] ^ t, raw[1] ^ t, t, raw[3] ^ t))
