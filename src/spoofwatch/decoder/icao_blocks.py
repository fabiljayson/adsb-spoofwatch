"""ICAO 24-bit address allocation blocks (Annex 10, Volume III).

The INVALID_ICAO rule rejects the two reserved addresses (000000 and
FFFFFF) and addresses that fall outside every block allocated to a
country.  The table is deliberately conservative: uncertain small
blocks are omitted rather than guessed, and the lookup is a binary
search over sorted inclusive ranges.
"""

from __future__ import annotations

from bisect import bisect_right

__all__ = ["BLOCKS", "country_for", "is_allocated"]

# (first address, last address, country/territory) -- inclusive.
_RAW_BLOCKS: tuple[tuple[int, int, str], ...] = (
    # ── Africa ──
    (0x004000, 0x0043FF, "Zimbabwe"),
    (0x006000, 0x006FFF, "Mozambique"),
    (0x008000, 0x00FFFF, "South Africa"),
    (0x010000, 0x017FFF, "Egypt"),
    (0x018000, 0x01FFFF, "Libya"),
    (0x020000, 0x027FFF, "Morocco"),
    (0x028000, 0x02FFFF, "Tunisia"),
    (0x030000, 0x0303FF, "Botswana"),
    (0x034000, 0x0343FF, "Cameroon"),
    (0x040000, 0x043FFF, "Ethiopia"),
    (0x04C000, 0x04C3FF, "Kenya"),
    (0x064000, 0x0643FF, "Nigeria"),
    # ── Middle East ──
    (0x06A000, 0x06A3FF, "Qatar"),
    (0x710000, 0x717FFF, "Saudi Arabia"),
    (0x896000, 0x896FFF, "United Arab Emirates"),
    # ── Europe ──
    (0x300000, 0x33FFFF, "Italy"),
    (0x340000, 0x37FFFF, "Spain"),
    (0x380000, 0x3BFFFF, "France"),
    (0x3C0000, 0x3FFFFF, "Germany"),
    (0x400000, 0x43FFFF, "United Kingdom"),
    (0x440000, 0x447FFF, "Austria"),
    (0x448000, 0x44FFFF, "Belgium"),
    (0x450000, 0x457FFF, "Denmark"),
    (0x458000, 0x45FFFF, "Finland"),
    (0x460000, 0x467FFF, "Norway"),
    (0x468000, 0x46FFFF, "Sweden"),
    (0x470000, 0x477FFF, "Switzerland"),
    (0x478000, 0x47FFFF, "Hungary"),
    (0x480000, 0x487FFF, "Netherlands"),
    (0x488000, 0x48FFFF, "Poland"),
    (0x490000, 0x497FFF, "Portugal"),
    (0x4A0000, 0x4A7FFF, "Romania"),
    (0x4B8000, 0x4BFFFF, "Turkey"),
    (0x4C0000, 0x4C7FFF, "Ireland"),
    # ── Asia and Oceania ──
    (0x718000, 0x71FFFF, "South Korea"),
    (0x730000, 0x737FFF, "Iran"),
    (0x750000, 0x757FFF, "Malaysia"),
    (0x768000, 0x76FFFF, "Singapore"),
    (0x780000, 0x7BFFFF, "China"),
    (0x7C0000, 0x7FFFFF, "Australia"),
    (0x800000, 0x83FFFF, "India"),
    (0x840000, 0x87FFFF, "Japan"),
    (0x880000, 0x887FFF, "Thailand"),
    (0x8A0000, 0x8A7FFF, "Indonesia"),
    (0xC80000, 0xC87FFF, "New Zealand"),
    # ── Americas ──
    (0x0D0000, 0x0D7FFF, "Mexico"),
    (0xA00000, 0xAFFFFF, "United States"),
    (0xC00000, 0xC3FFFF, "Canada"),
    (0xE00000, 0xE3FFFF, "Argentina"),
    (0xE40000, 0xE7FFFF, "Brazil"),
)

BLOCKS: tuple[tuple[int, int, str], ...] = tuple(sorted(_RAW_BLOCKS))
_STARTS: tuple[int, ...] = tuple(block[0] for block in BLOCKS)


def _parse(icao: str) -> int | None:
    text = icao.strip().upper()
    if len(text) != 6:
        return None
    try:
        return int(text, 16)
    except ValueError:
        return None


def country_for(icao: str) -> str | None:
    """Return the country/territory for a 6-hex-digit ICAO address, or None."""
    value = _parse(icao)
    if value is None:
        return None
    index = bisect_right(_STARTS, value) - 1
    if index >= 0:
        first, last, country = BLOCKS[index]
        if first <= value <= last:
            return country
    return None


def is_allocated(icao: str) -> bool:
    """True when the ICAO address falls inside a known allocated block."""
    return country_for(icao) is not None
