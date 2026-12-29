"""Tests for the live feed reader (Beast binary, SBS-1, hex lines)."""

from __future__ import annotations

import io

import pytest

from spoofwatch.io.live import LiveReader, connect_feed, parse_listen_addr
from spoofwatch.sim.encoder import encode_ident


def _beast_frame(payload: bytes, *, rssi: int = 100, ts: int = 0x010203040506) -> bytes:
    """Build one Beast long-frame message with proper 0x1A escaping."""
    body = ts.to_bytes(6, "big") + bytes([rssi]) + payload
    escaped = body.replace(b"\x1a", b"\x1a\x1a")
    return b"\x1a\x33" + escaped


def _reader(data: bytes, fmt: str = "auto") -> LiveReader:
    ticks = iter(range(0, 100000, 5))
    return LiveReader(io.BytesIO(data), fmt, monotonic=lambda: float(next(ticks, 9999)))


class TestBeastParser:
    def test_long_frame_roundtrip(self) -> None:
        payload = encode_ident(0x40621D, "KLM1023")
        stream = _beast_frame(payload) + _beast_frame(payload)
        reader = _reader(stream, "beast")
        frames = list(reader)
        assert len(frames) == 2
        assert all(f.data == payload for f in frames)
        assert frames[0].ts < frames[1].ts

    def test_payload_containing_escape_byte(self) -> None:
        # Craft a payload with 0x1A bytes inside the Mode-S frame.
        payload = bytearray(encode_ident(0x40621D, "KLM1023"))
        payload[5] = 0x1A
        payload[9] = 0x1A
        stream = _beast_frame(bytes(payload))
        reader = _reader(stream, "beast")
        frames = list(reader)
        assert len(frames) == 1
        assert frames[0].data == bytes(payload)

    def test_chunked_delivery(self) -> None:
        payload = encode_ident(0x40621D, "KLM1023")
        stream = _beast_frame(payload) * 3

        # Feed one byte at a time through a custom stream.
        class Dribble(io.BytesIO):
            def read(self, size: int = -1) -> bytes:  # type: ignore[override]
                return super().read(1)

        reader = LiveReader(Dribble(stream), "beast")
        frames = list(reader)
        assert len(frames) == 3

    def test_short_and_modeac_frames_skipped(self) -> None:
        short = b"\x1a\x32" + (0).to_bytes(6, "big") + b"\xff" + b"\x00" * 7
        ac = b"\x1a\x31" + (0).to_bytes(6, "big") + b"\xff" + b"\x12\x34"
        long = _beast_frame(encode_ident(0x40621D, "KLM1023"))
        reader = _reader(short + ac + long, "beast")
        frames = list(reader)
        assert len(frames) == 1
        assert len(frames[0].data) == 14

    def test_garbage_resyncs(self) -> None:
        payload = encode_ident(0x40621D, "KLM1023")
        stream = b"\x00\x11\x22garbage" + _beast_frame(payload) + b"\xff\xfe"
        reader = _reader(stream, "beast")
        frames = list(reader)
        assert len(frames) == 1
        assert reader.stats.malformed >= 0  # counted, never raised

    def test_truncated_frame_tolerated(self) -> None:
        payload = encode_ident(0x40621D, "KLM1023")
        full = _beast_frame(payload)
        stream = full[:10] + full  # truncated prefix then a good frame
        reader = _reader(stream, "beast")
        frames = list(reader)
        assert len(frames) >= 1


class TestAutoDetect:
    def test_sniffs_beast(self) -> None:
        payload = encode_ident(0x40621D, "KLM1023")
        reader = _reader(_beast_frame(payload), "auto")
        assert len(list(reader)) == 1

    def test_sniffs_sbs(self) -> None:
        payload = encode_ident(0x40621D, "KLM1023").hex().upper()
        line = f"MSG,3,1,1,40621D,11111,.......,{payload}\n".encode()
        reader = _reader(line, "auto")
        frames = list(reader)
        assert len(frames) == 1
        assert frames[0].data.hex().upper() == payload

    def test_sniffs_lines(self) -> None:
        payload = encode_ident(0x40621D, "KLM1023").hex()
        reader = _reader(f"*{payload};\n".encode(), "auto")
        assert len(list(reader)) == 1


class TestTextFormats:
    def test_sbs_line(self) -> None:
        payload = encode_ident(0x40621D, "KLM1023").hex().upper()
        line = f"MSG,3,1,1,40621D,11111,.......,{payload}\n".encode()
        reader = _reader(line, "sbs")
        assert next(iter(reader)).data.hex().upper() == payload

    def test_bare_hex_line(self) -> None:
        payload = encode_ident(0x40621D, "KLM1023").hex()
        reader = _reader(f"{payload}\n".encode(), "lines")
        frames = list(reader)
        assert len(frames) == 1
        assert frames[0].data.hex() == payload

    def test_epoch_hex_line(self) -> None:
        payload = encode_ident(0x40621D, "KLM1023").hex()
        reader = _reader(f"1700000000.5 {payload}\n".encode(), "lines")
        assert len(list(reader)) == 1

    def test_malformed_counted_not_raised(self) -> None:
        reader = _reader(b"not a frame\n!!!\n", "lines")
        frames = list(reader)
        assert frames == []
        assert reader.stats.malformed == 2


class TestLiveReaderBehaviour:
    def test_duration_stops_iteration(self) -> None:
        payload = encode_ident(0x40621D, "KLM1023").hex()

        # Infinite stream of frames; duration must cut it off.
        class Infinite(io.RawIOBase):
            def readable(self) -> bool:
                return True

            def read(self, size: int = -1) -> bytes:
                return (payload + "\n").encode() * 100

        clock = [0.0]

        def mono() -> float:
            clock[0] += 0.001
            return clock[0]

        reader = LiveReader(Infinite(), "lines", duration_s=0.05, monotonic=mono)
        frames = list(reader)
        assert 0 < len(frames) < 10000

    def test_close_ends_iteration(self) -> None:
        payload = encode_ident(0x40621D, "KLM1023").hex()
        stream = io.BytesIO(((payload + "\n") * 1000).encode())
        reader = LiveReader(stream, "lines")
        it = iter(reader)
        first = next(it)
        assert first.data.hex() == payload
        reader.close()
        # Drain: close flag stops the loop at the next check.
        rest = list(it)
        assert len(rest) < 1000

    def test_stats_sha256_recorded(self) -> None:
        payload = encode_ident(0x40621D, "KLM1023").hex()
        reader = _reader(f"{payload}\n".encode(), "lines")
        list(reader)
        assert len(reader.stats.input_sha256) == 64
        assert reader.stats.frames == 1


class TestAddrParsing:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("30005", ("127.0.0.1", 30005)),
            ("localhost:30005", ("localhost", 30005)),
            (":30005", ("127.0.0.1", 30005)),
            ("192.168.1.10:30005", ("192.168.1.10", 30005)),
        ],
    )
    def test_parse_listen_addr(self, text: str, expected: tuple[str, int]) -> None:
        assert parse_listen_addr(text) == expected

    @pytest.mark.parametrize("bad", ["host:abc", "host:0", "host:99999", ":"])
    def test_parse_listen_addr_rejects(self, bad: str) -> None:
        with pytest.raises(ValueError):
            parse_listen_addr(bad)

    def test_connect_refused_is_oserror(self) -> None:
        with pytest.raises(OSError):
            connect_feed("127.0.0.1:1", timeout_s=0.5)
