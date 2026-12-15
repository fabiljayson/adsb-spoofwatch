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
