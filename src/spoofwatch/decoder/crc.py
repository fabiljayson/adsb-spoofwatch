"""Mode S CRC-24 (ICAO Annex 10 Vol IV, generator 0x1FFF409).

Byte-at-a-time table-driven remainder, equivalent to the bit-by-bit long
division over GF(2). For DF17/DF18 a valid frame has remainder 0.
"""

from __future__ import annotations

__all__ = ["CRC24_POLY", "crc24", "crc_ok"]

CRC24_POLY = 0x1FFF409
_MASK24 = 0xFFFFFF

# ── Lookup table ──────────────────────────────────────────────


def _build_table() -> tuple[int, ...]:
    table = [0] * 256
    for i in range(256):
        c = i << 16
        for _ in range(8):
            c = ((c << 1) ^ 0xFFF409) if (c & 0x800000) else (c << 1)
        table[i] = c & _MASK24
    return tuple(table)


_TABLE = _build_table()


# ── Public API ────────────────────────────────────────────────


def crc24(frame: bytes) -> int:
    """Return the 24-bit CRC remainder of `frame` (data + parity bytes).

    The whole message is fed through the table; for a frame whose last
    three bytes are its parity field the result is 0 when valid.
    """
    crc = 0
    for byte in frame:
        crc = ((crc << 8) & _MASK24) ^ _TABLE[((crc >> 16) ^ byte) & 0xFF]
    return crc


def crc_ok(frame: bytes) -> bool:
    """True when `frame` carries a self-consistent CRC-24 parity."""
    return crc24(frame) == 0
