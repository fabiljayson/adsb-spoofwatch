from __future__ import annotations

import io
from pathlib import Path

import pytest

from spoofwatch.io.reader import FrameReader, InputError, RawFrame, open_input

FRAME = "8D4840D6202CC371C32CE0576098"
FRAME2 = "8D40621D58C382D690C8AC2863A7"


def _reader(text: str, **kwargs: object) -> FrameReader:
    return FrameReader(io.BytesIO(text.encode()), close_stream=False, **kwargs)  # type: ignore[arg-type]


def _frames(reader: FrameReader) -> list[RawFrame]:
    return list(reader)


# ── Formats ───────────────────────────────────────────────────


def test_avr_format() -> None:
    reader = _reader(f"*{FRAME};\n")
    frames = _frames(reader)
    assert len(frames) == 1
    assert frames[0].data.hex().upper() == FRAME
    assert frames[0].ts > 0.0  # synthetic clock
    assert reader.stats.synthetic_time is True
    assert reader.stats.frames == 1
    assert reader.stats.malformed == 0


def test_epoch_format() -> None:
    reader = _reader(f"1734250000.125 {FRAME}\n")
    frames = _frames(reader)
    assert frames[0].ts == pytest.approx(1734250000.125)
    assert frames[0].data.hex().upper() == FRAME
    assert reader.stats.synthetic_time is False


def test_mlat_format() -> None:
    # 12 hex digits of 12 MHz counter + 28 hex digits of frame.
    counter = 12_000_000 * 10  # exactly 10.0 s
    line = f"@{counter:012X}{FRAME};\n"
    reader = _reader(line)
    frames = _frames(reader)
    assert len(frames) == 1
    assert frames[0].ts == pytest.approx(10.0)
    assert frames[0].data.hex().upper() == FRAME


def test_mlat_fast_path() -> None:
    # Same as above but exercising the no-newline-terminated fast path is
    # covered implicitly; here just confirm a batch of MLAT lines streams.
    lines = "".join(f"@{(i * 120_000):012X}{FRAME};\n" for i in range(5))
    reader = _reader(lines)
    frames = _frames(reader)
    assert [f.ts for f in frames] == pytest.approx([0.0, 0.01, 0.02, 0.03, 0.04])


# ── Malformed input ───────────────────────────────────────────


@pytest.mark.parametrize(
    "line",
    [
        "   \n",
        "not a frame\n",
        f"*{FRAME}\n",  # missing ';'
        f"*{FRAME[:-2]};\n",  # odd/short hex
        f"*{'zz' * 14};\n",  # non-hex
        f"@{'zz' * 20}{FRAME};\n",  # bad counter
        "nan 8D4840D6202CC371C32CE0576098\n",  # non-finite ts
        "-1 8D4840D6202CC371C32CE0576098\n",  # negative ts
        f"{FRAME}\n",  # bare hex, no timestamp wrapper
        f"1.0 {FRAME} extra\n",  # too many fields
    ],
)
def test_malformed_lines_are_counted_and_skipped(line: str) -> None:
    reader = _reader(line + f"1.0 {FRAME}\n")
    frames = _frames(reader)
    assert len(frames) == 1
    assert reader.stats.malformed == 1
    assert reader.stats.frames == 1


def test_long_line_is_malformed_not_fatal() -> None:
    long_line = "x" * 5000 + "\n"
    reader = _reader(long_line + f"1.0 {FRAME}\n", max_line_chars=128)
    frames = _frames(reader)
    assert len(frames) == 1
    assert reader.stats.malformed == 1


def test_binary_garbage_never_raises() -> None:
    payload = bytes(range(256)) * 4 + b"\x00\xff\n*" + FRAME.encode() + b";\n"
    reader = _reader(payload.decode("latin1"))
    frames = _frames(reader)
    assert reader.stats.malformed >= 1
    assert all(isinstance(f, RawFrame) for f in frames)


# ── Ordering ──────────────────────────────────────────────────


def test_out_of_order_within_tolerance_is_counted() -> None:
    # t=1.0 arrives after t=2.0 (within the 5 s tolerance): kept, flagged
    # reordered, and flushed by the reorder buffer.
    text = f"2.0 {FRAME}\n1.0 {FRAME2}\n3.0 {FRAME}\n"
    reader = _reader(text)
    frames = _frames(reader)
    assert sorted(f.ts for f in frames) == [1.0, 2.0, 3.0]
    assert reader.stats.reordered == 1
    assert reader.stats.out_of_order == 0


def test_far_out_of_order_is_dropped() -> None:
    text = (
        f"100.0 {FRAME}\n"
        f"1.0 {FRAME2}\n"  # 99 s backwards: beyond 5 s tolerance
        f"101.0 {FRAME}\n"
    )
    reader = _reader(text)
    frames = _frames(reader)
    assert [f.ts for f in frames] == [100.0, 101.0]
    assert reader.stats.out_of_order == 1
    assert reader.stats.frames == 3


# ── Limits ────────────────────────────────────────────────────


def test_max_file_mb_limit() -> None:
    reader = _reader(f"1.0 {FRAME}\n" * 10, max_file_mb=1e-9)
    with pytest.raises(InputError, match="size limit"):
        _frames(reader)


def test_input_sha256_recorded() -> None:
    import hashlib

    text = f"1.0 {FRAME}\n"
    reader = _reader(text)
    _frames(reader)
    assert reader.stats.input_sha256 == hashlib.sha256(text.encode()).hexdigest()


def test_open_input_missing_and_directory(tmp_path: Path) -> None:
    with pytest.raises(InputError, match="not found"):
        open_input(tmp_path / "absent.avr")
    with pytest.raises(InputError, match="directory"):
        open_input(tmp_path)


def test_open_input_size_limit(tmp_path: Path) -> None:
    big = tmp_path / "big.avr"
    big.write_bytes(b"x" * 2048)
    with pytest.raises(InputError, match="MB limit"):
        open_input(big, max_file_mb=1e-6)
    stream = open_input(big, max_file_mb=1.0)
    stream.close()
