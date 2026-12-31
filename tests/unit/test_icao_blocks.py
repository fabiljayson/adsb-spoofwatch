from __future__ import annotations

import itertools

import pytest

from spoofwatch.decoder.icao_blocks import BLOCKS, country_for, is_allocated


def test_blocks_are_sorted_and_disjoint() -> None:
    for (first, last, _), (next_first, _, _) in itertools.pairwise(BLOCKS):
        assert first <= last
        assert last < next_first


@pytest.mark.parametrize(
    ("icao", "country"),
    [
        ("4840D6", "Netherlands"),
        ("40621D", "United Kingdom"),
        ("0340A1", "Cameroon"),
        ("3C6444", "Germany"),
        ("A00001", "United States"),
        ("034FFF", "Cameroon"),
        ("150A2B", "Russian Federation"),
        ("7801F3", "China"),
        ("0A0123", "Algeria"),
        ("4B8000", "Türkiye"),
        ("E48F10", "Brazil"),
        ("F00010", "ICAO(1)"),
    ],
)
def test_known_allocated_blocks(icao: str, country: str) -> None:
    assert country_for(icao) == country
    assert is_allocated(icao)


@pytest.mark.parametrize("icao", ["000000", "FFFFFF", "000001", "000ABC", "2FFFFF", "B00000"])
def test_unallocated_addresses(icao: str) -> None:
    assert not is_allocated(icao)
    assert country_for(icao) is None


@pytest.mark.parametrize("text", ["", "12345", "1234567", "ZZZZZZ", "  "])
def test_invalid_text_is_not_allocated(text: str) -> None:
    assert not is_allocated(text)


def test_lookup_is_case_insensitive() -> None:
    assert country_for("4840d6") == "Netherlands"


def test_table_covers_full_amendment_92_allocation() -> None:
    # Table 9-1, Amendment 92: 196 rows (ICAO(2) appears twice).
    assert len(BLOCKS) == 196
    assert len({country for _, _, country in BLOCKS}) >= 190


def test_block_sizes_are_powers_of_two_and_aligned() -> None:
    for first, last, country in BLOCKS:
        size = last - first + 1
        assert size & (size - 1) == 0, country
        assert first % size == 0, country


def test_amendment_92_corrections() -> None:
    # Ethiopia holds 040000-040FFF only; 041000 is not Ethiopian.
    assert country_for("040FFF") == "Ethiopia"
    assert country_for("041000") != "Ethiopia"
