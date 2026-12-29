"""Streaming reader for ADS-B recordings.

Three line formats are accepted (docs/Architecture.md):

* AVR: ``*HEX;`` (14 or 28 bytes of hex frame between ``*`` and ``;``)
* MLAT AVR: ``@TTTTTTTTTTTTHEX;`` (12 hex digits of 12 MHz timestamp)
* ``epoch HEX``: a Unix timestamp, whitespace, then the hex frame

Input hardening (docs/security.md): only hex frames of an accepted length are
parsed, line length and file size are bounded, timestamps must be finite and
non-negative, and out-of-order frames are re-sorted in a small buffer or
counted and dropped.  Nothing here raises on hostile line content: bad lines
are counted as ``malformed`` and skipped.
"""

from __future__ import annotations

import hashlib
import heapq
import math
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

__all__ = ["FrameReader", "InputError", "RawFrame", "ReaderStats", "open_input"]


class InputError(ValueError):
    """Raised for unreadable input or when an input limit is exceeded."""


@dataclass(frozen=True, slots=True)
class RawFrame:
    """One undecoded frame with its timestamp in seconds."""

    ts: float
    data: bytes
    line_no: int = 0


@dataclass(slots=True)
class ReaderStats:
    """Counters describing what the reader saw."""

    lines: int = 0
    frames: int = 0
    malformed: int = 0
    out_of_order: int = 0
    reordered: int = 0
    synthetic_time: bool = False
    bytes_read: int = 0
    input_sha256: str = ""


_MLAT_RATE = 12_000_000.0
_SYNTHETIC_STEP_S = 0.05  # nominal 20 frames per second when no timestamp exists


@dataclass(slots=True)
class _Line:
    number: int
    raw: bytes


class FrameReader:
    """Iterate :class:`RawFrame` objects from a binary stream.

    The reader owns the stream and closes it when iteration finishes.  After
    iteration, ``stats`` holds the counts and ``stats.input_sha256`` the hash
    of every byte read.
    """

    def __init__(
        self,
        stream: BinaryIO,
        *,
        max_file_mb: float = 512.0,
        max_line_chars: int = 128,
        reorder_buffer_s: float = 2.0,
        timestamp_tolerance_s: float = 5.0,
        close_stream: bool = True,
    ) -> None:
        self._stream = stream
        self._max_bytes = int(max_file_mb * 1024 * 1024)
        self._max_line_chars = max_line_chars
        self._reorder_s = reorder_buffer_s
        self._tolerance_s = timestamp_tolerance_s
        self._close_stream = close_stream
        self.stats = ReaderStats()
        self._hasher = hashlib.sha256()
        self._synthetic_last = 0.0
        self._seq = 0
        self._last_ts = -math.inf
        self._pending: list[tuple[float, int, RawFrame]] = []
        self._watermark = -math.inf

    # ── Line handling ──────────────────────────────────────────

    def _bounded_lines(self) -> Iterator[_Line]:
        """Yield lines up to ``max_line_chars``; longer lines count as malformed.

        A line longer than the limit is consumed in chunks so a 1 MB single
        line never grows in memory and is rejected quickly.
        """
        limit = self._max_line_chars
        number = 0
        while True:
            chunk = self._stream.readline(limit + 2)
            if not chunk:
                return
            self.stats.bytes_read += len(chunk)
            if self.stats.bytes_read > self._max_bytes:
                raise InputError(
                    f"input exceeds the size limit of {self._max_bytes // (1024 * 1024)} MB "
                    "(set SPOOFWATCH_MAX_FILE_MB to raise it)"
                )
            self._hasher.update(chunk)
            number += 1
            if chunk.endswith(b"\n") or chunk.endswith(b"\r"):
                if len(chunk.rstrip(b"\r\n")) > limit:
                    self.stats.malformed += 1
                    continue
                yield _Line(number, chunk)
                continue
            if len(chunk) > limit:
                # Unterminated over-long line: drain the rest without storing it.
                while True:
                    rest = self._stream.readline(65_536)
                    if not rest:
                        break
                    self.stats.bytes_read += len(rest)
                    if self.stats.bytes_read > self._max_bytes:
                        raise InputError(
                            f"input exceeds the size limit of {self._max_bytes // (1024 * 1024)} MB"
                        )
                    self._hasher.update(rest)
                    if rest.endswith(b"\n"):
                        break
                self.stats.malformed += 1
                continue
            yield _Line(number, chunk)

    # ── Format parsing ─────────────────────────────────────────

    def _parse_line(self, line: bytes) -> tuple[float | None, bytes] | None:
        """Return ``(ts_or_None, frame_bytes)`` or ``None`` for malformed input."""
        text = line.strip()
        if not text:
            return None
        if text.startswith(b"*"):
            # AVR: *HEX;
            if not text.endswith(b";"):
                return None
            hex_part = text[1:-1]
            if len(hex_part) not in (28, 56):
                return None
            try:
                return None, bytes.fromhex(hex_part.decode("ascii"))
            except (ValueError, UnicodeDecodeError):
                return None
        if text.startswith(b"@"):
            # MLAT AVR: @TTTTTTTTTTTTHEX;
            if not text.endswith(b";"):
                return None
            body = text[1:-1]
            if len(body) not in (40, 68):
                return None
            ts_part = body[:12]
            hex_part = body[12:]
            try:
                counter = int(ts_part.decode("ascii"), 16)
                frame = bytes.fromhex(hex_part.decode("ascii"))
            except (ValueError, UnicodeDecodeError):
                return None
            return counter / _MLAT_RATE, frame
        # epoch HEX (also tolerate a trailing ';' and leading '*')
        parts = text.split()
        if len(parts) != 2:
            return None
        ts_text, hex_text = parts
        try:
            ts = float(ts_text)
        except ValueError:
            return None
        if not math.isfinite(ts) or ts < 0.0:
            return None
        if not hex_text.isascii():
            return None
        hex_text = hex_text.lstrip(b"*").rstrip(b";")
        if len(hex_text) not in (28, 56):
            return None
        try:
            return ts, bytes.fromhex(hex_text.decode("ascii"))
        except ValueError:
            return None

    # ── Ordering and buffering ─────────────────────────────────

    def _emit_ready(self) -> Iterator[RawFrame]:
        """Pop frames that are safely past the reorder horizon."""
        horizon = self._watermark - self._reorder_s
        while self._pending and self._pending[0][0] <= horizon:
            _, _, frame = heapq.heappop(self._pending)
            yield frame

    def _accept(self, ts: float, data: bytes, line_no: int) -> Iterator[RawFrame]:
        if ts < self._last_ts - self._tolerance_s:
            # Too far out of order to trust: count and drop (never trust blindly).
            self.stats.out_of_order += 1
            return
        if ts < self._watermark:
            self.stats.reordered += 1
        self._last_ts = ts if ts > self._last_ts else self._last_ts
        if not self._pending and ts >= self._watermark:
            # Fast path: already in order, emit without touching the heap.
            self._watermark = ts
            yield RawFrame(ts=ts, data=data, line_no=line_no)
            return
        if ts > self._watermark:
            self._watermark = ts
        self._seq += 1
        frame = RawFrame(ts=ts, data=data, line_no=line_no)
        heapq.heappush(self._pending, (ts, self._seq, frame))
        yield from self._emit_ready()

    # ── Iteration ──────────────────────────────────────────────

    def __iter__(self) -> Iterator[RawFrame]:
        stats = self.stats
        stream = self._stream
        limit = self._max_line_chars
        max_bytes = self._max_bytes
        hasher = self._hasher
        pending = self._pending
        reorder = self._reorder_s
        tolerance = self._tolerance_s
        pop = heapq.heappop
        push = heapq.heappush
        parse_line = self._parse_line
        number = 0
        bytes_read = stats.bytes_read
        lines = 0
        malformed = stats.malformed
        frames = stats.frames
        reordered = stats.reordered
        out_of_order = stats.out_of_order
        synthetic = stats.synthetic_time
        last_ts = self._last_ts
        watermark = self._watermark
        synthetic_last = self._synthetic_last
        seq = self._seq
        try:
            while True:
                chunk = stream.readline(limit + 2)
                if not chunk:
                    break
                bytes_read += len(chunk)
                if bytes_read > max_bytes:
                    raise InputError(
                        "input exceeds the size limit "
                        f"of {max_bytes // (1024 * 1024)} MB "
                        "(set SPOOFWATCH_MAX_FILE_MB to raise it)"
                    )
                hasher.update(chunk)
                number += 1
                if chunk.endswith(b"\n") or chunk.endswith(b"\r"):
                    if len(chunk.rstrip(b"\r\n")) > limit:
                        malformed += 1
                        continue
                elif len(chunk) > limit:
                    # Unterminated over-long line: drain without storing it.
                    while True:
                        rest = stream.readline(65_536)
                        if not rest:
                            break
                        bytes_read += len(rest)
                        if bytes_read > max_bytes:
                            raise InputError(
                                f"input exceeds the size limit of {max_bytes // (1024 * 1024)} MB"
                            )
                        hasher.update(rest)
                        if rest.endswith(b"\n"):
                            break
                    malformed += 1
                    continue
                lines += 1
                # Fast path: "@TTTTTTTTTTTTHEX;" MLAT AVR line ending in LF.
                if (
                    len(chunk) in (42, 70)
                    and chunk[0] == 64
                    and chunk[-2] == 59
                    and chunk[-1] == 10
                ):
                    body = chunk[1:-2]
                    try:
                        counter = int(body[:12], 16)
                        data = bytes.fromhex(body[12:].decode("ascii"))
                    except (ValueError, UnicodeDecodeError):
                        malformed += 1
                        continue
                    ts: float | None = counter / _MLAT_RATE
                else:
                    parsed = parse_line(chunk)
                    if parsed is None:
                        malformed += 1
                        continue
                    ts, data = parsed
                if ts is None:
                    synthetic = True
                    ts = synthetic_last + _SYNTHETIC_STEP_S
                    synthetic_last = ts
                frames += 1
                if ts < last_ts - tolerance:
                    out_of_order += 1
                    continue
                if ts < watermark:
                    reordered += 1
                if ts > last_ts:
                    last_ts = ts
                if not pending and ts >= watermark:
                    watermark = ts
                    yield RawFrame(ts=ts, data=data, line_no=number)
                    continue
                if ts > watermark:
                    watermark = ts
                seq += 1
                push(pending, (ts, seq, RawFrame(ts=ts, data=data, line_no=number)))
                horizon = watermark - reorder
                while pending and pending[0][0] <= horizon:
                    yield pop(pending)[2]
            while pending:
                yield pop(pending)[2]
        finally:
            self._last_ts = last_ts
            self._watermark = watermark
            self._synthetic_last = synthetic_last
            self._seq = seq
            stats.lines = lines
            stats.bytes_read = bytes_read
            stats.malformed = malformed
            stats.frames = frames
            stats.reordered = reordered
            stats.out_of_order = out_of_order
            stats.synthetic_time = synthetic
            stats.input_sha256 = hasher.hexdigest()
            if self._close_stream:
                stream.close()


def open_input(path: str | Path, *, max_file_mb: float = 512.0) -> BinaryIO:
    """Open a recording path (or stdin for ``-``), enforcing the size limit."""
    if str(path) == "-":
        return sys.stdin.buffer
    candidate = Path(path)
    if not candidate.exists():
        raise InputError(f"input file not found: {candidate}")
    if candidate.is_dir():
        raise InputError(f"input path is a directory: {candidate}")
    size = candidate.stat().st_size
    limit = int(max_file_mb * 1024 * 1024)
    if size > limit:
        raise InputError(
            f"input file is {size / (1024 * 1024):.1f} MB, above the "
            f"{limit // (1024 * 1024)} MB limit (set SPOOFWATCH_MAX_FILE_MB to raise it): "
            f"{candidate}"
        )
    try:
        return candidate.open("rb")
    except OSError as exc:
        raise InputError(f"cannot read input file {candidate}: {exc}") from exc
