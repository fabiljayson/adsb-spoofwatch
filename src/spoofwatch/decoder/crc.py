"""Mode S CRC-24 (ICAO Annex 10 Vol IV, generator 0x1FFF409).

Byte-at-a-time table-driven remainder, equivalent to the bit-by-bit long
division over GF(2).  The last three bytes of a frame are its parity
field: ``crc24`` returns the data remainder XOR that parity, which is 0
for a valid frame — the same value pyModeS ``crc_remainder`` produces.
"""

from __future__ import annotations

__all__ = ["CRC24_POLY", "crc24", "crc_ok", "parity24"]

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


def _remainder(data: bytes) -> int:
    """Table-driven CRC-24 remainder of ``data`` (no parity stripping)."""
    crc = 0
    for byte in data:
        crc = ((crc << 8) & _MASK24) ^ _TABLE[((crc >> 16) ^ byte) & 0xFF]
    return crc


def crc24(frame: bytes) -> int:
    """Return the 24-bit CRC remainder of ``frame``.

    Mirrors the oracle (``pyModeS._bits.crc_remainder``): every byte
    before the final three is fed through the table and the trailing
    24-bit parity field is XORed in.  A valid DF17/DF18 frame yields 0.
    For inputs shorter than three bytes the whole input is treated as
    data with an implicit zero parity.
    """
    if len(frame) >= 3:
        parity = int.from_bytes(frame[-3:], "big")
        return (_remainder(frame[:-3]) ^ parity) & _MASK24
    return _remainder(frame)


def crc_ok(frame: bytes) -> bool:
    """True when ``frame`` carries a self-consistent CRC-24 parity."""
    return crc24(frame) == 0


# ── Encoder support ───────────────────────────────────────────


def parity24(body: bytes) -> int:
    """Return the 24-bit parity that makes ``body + parity`` have CRC zero.

    With oracle remainder semantics the check is linear:
    ``crc24(body + p) == remainder(body) ^ p``, so the parity is simply
    the data remainder.  Used only by the simulator's encoder.
    """
    return _remainder(body)
