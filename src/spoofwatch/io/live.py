"""Live input adapters: dump1090/readsb feeds over TCP.

Supported wire formats (``--input-format``):

* ``beast`` — Mode-S Beast binary (port 30005): ``0x1A`` escape, type byte
  (``'1'`` Mode-AC, ``'2'`` Mode-S short, ``'3'`` Mode-S long), 6-byte MLAT
  timestamp, 1-byte signal level, payload; embedded ``0x1A`` bytes are
  doubled.  Only 14-byte long frames (DF17 extended squitter) are emitted.
* ``sbs`` — SBS-1/BaseStation text (port 30003): ``MSG,...,HEX`` lines.
* ``lines`` — newline-delimited text: ``*HEX;``, ``@MLATHEX;``,
  ``epoch HEX`` or a bare hex frame per line.
* ``auto`` — sniff the first bytes: ``0x1A`` → beast, ``MSG,`` → sbs,
  otherwise lines.

Timestamps come from the local monotonic clock at receipt time (Beast MLAT
timestamps are uncalibrated counters), so time-based rules see real elapsed
time.  Nothing raises on hostile input: bad bytes/lines are counted as
``malformed`` and skipped.
"""

from __future__ import annotations

import contextlib
import hashlib
import time
from collections.abc import Callable, Iterator
from typing import BinaryIO, cast

from spoofwatch.io.reader import RawFrame, ReaderStats

__all__ = ["LiveReader", "connect_feed", "parse_listen_addr"]

_ESC = 0x1A
# type byte -> Mode-S payload length in bytes (Mode-AC / short / long)
_BEAST_TYPES = {0x31: 2, 0x32: 7, 0x33: 14}
_LONG_FRAME_BYTES = 14

_HEX_DIGITS = frozenset(b"0123456789abcdefABCDEF")
_FRAME_HEX_LENS = (28, 56)


class _BeastParser:
    """Incremental Mode-S Beast framer.

    ``feed`` accepts arbitrary byte chunks and returns 14-byte Mode-S long
    frame payloads.  ``malformed`` counts bytes that could not be framed.
    """

    def __init__(self) -> None:
        self._buf = bytearray()
        self.malformed = 0

    def feed(self, data: bytes) -> list[bytes]:
        self._buf += data
        out: list[bytes] = []
        while True:
            start = self._find_sync()
            if start is None:
                self._drop_prefix()
                break
            del self._buf[:start]
            status = self._try_frame(out)
            if status == "need":
                break
            # "frame" or "resync": loop and look for the next frame
        return out

    def flush(self) -> list[bytes]:
        self._buf.clear()
        return []

    # ── internals ──────────────────────────────────────────────

    def _find_sync(self) -> int | None:
        buf = self._buf
        n = len(buf)
        i = 0
        while i + 1 < n:
            if buf[i] == _ESC and buf[i + 1] in _BEAST_TYPES and (i == 0 or buf[i - 1] != _ESC):
                return i
            i += 1
        return None

    def _drop_prefix(self) -> None:
        """Discard bytes that cannot start a frame, keeping a trailing ESC."""
        if self._buf and self._buf[-1] == _ESC:
            del self._buf[:-1]
        else:
            self._buf.clear()

    def _try_frame(self, out: list[bytes]) -> str:
        """Consume one frame at ``buf[0] == 0x1A``.

        Returns ``"frame"`` when a frame was consumed, ``"resync"`` when the
        buffer should be rescanned from a later offset, or ``"need"`` when
        more input is required.
        """
        buf = self._buf
        type_byte = buf[1]
        msg_len = _BEAST_TYPES[type_byte]
        need = 7 + msg_len  # 6 timestamp + 1 signal + payload, unescaped

        body = bytearray()
        pos = 2
        n = len(buf)
        while len(body) < need:
            if pos >= n:
                return "need"
            byte = buf[pos]
            if byte == _ESC:
                if pos + 1 >= n:
                    return "need"
                nxt = buf[pos + 1]
                if nxt == _ESC:
                    body.append(_ESC)
                    pos += 2
                    continue
                if nxt in _BEAST_TYPES:
                    # Next frame starts early: current frame is truncated.
                    self.malformed += 1
                    del buf[:pos]
                    return "resync"
                # Lone escape followed by something else: drop both bytes.
                self.malformed += 1
                pos += 2
                continue
            body.append(byte)
            pos += 1

        payload = bytes(body[7 : 7 + msg_len])
        del buf[:pos]
        if msg_len == _LONG_FRAME_BYTES:
            out.append(payload)
        return "frame"


# ── Text line parsing ─────────────────────────────────────────


def _hex_payload(text: bytes) -> bytes | None:
    text = text.strip().strip(b"*").rstrip(b";").strip()
    if len(text) not in _FRAME_HEX_LENS or not set(text) <= _HEX_DIGITS:
        return None
    try:
        return bytes.fromhex(text.decode("ascii"))
    except (ValueError, UnicodeDecodeError):
        return None


def _parse_text_line(line: bytes) -> bytes | None:
    """Parse one text line; returns frame bytes or ``None``."""
    line = line.strip()
    if not line:
        return None
    if line.startswith(b"MSG,"):
        # SBS-1: MSG,type,...) — frame hex is the last comma field.
        fields = line.split(b",")
        return _hex_payload(fields[-1]) if fields else None
    if line.startswith(b"@"):
        # MLAT AVR: @TTTTTTTTTTTTHEX;
        if not line.endswith(b";"):
            return None
        body = line[1:-1]
        if len(body) <= 12:
            return None
        counter, hex_part = body[:12], body[12:]
        if not (set(counter) <= _HEX_DIGITS and set(hex_part) <= _HEX_DIGITS):
            return None
        if len(hex_part) not in _FRAME_HEX_LENS:
            return None
        try:
            return bytes.fromhex(hex_part.decode("ascii"))
        except (ValueError, UnicodeDecodeError):
            return None
    if line.startswith(b"*") and line.endswith(b";"):
        return _hex_payload(line[1:-1])
    parts = line.split()
    if len(parts) == 2:
        try:
            ts = float(parts[0])
        except ValueError:
            return None
        if ts != ts or ts < 0:  # NaN / negative
            return None
        return _hex_payload(parts[1])
    return _hex_payload(line)  # bare hex frame


# ── Live reader ───────────────────────────────────────────────


class LiveReader:
    """Iterable of :class:`RawFrame` read from a live TCP feed.

    ``stream`` is a binary file object (e.g. ``socket.makefile("rb")``).
    ``fmt`` is ``auto``, ``beast``, ``sbs`` or ``lines``.  ``duration_s``
    bounds the capture (0 = until EOF/stop).  ``close()`` ends iteration
    early (the CLI calls it on SIGINT).
    """

    def __init__(
        self,
        stream: BinaryIO,
        fmt: str = "auto",
        *,
        duration_s: float = 0.0,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        if fmt not in ("auto", "beast", "sbs", "lines"):
            raise ValueError(f"unknown input format {fmt!r}")
        self._stream = stream
        self._fmt = fmt
        self._duration_s = duration_s
        self._monotonic = monotonic
        self.stats = ReaderStats()
        self._hasher = hashlib.sha256()
        self._deadline: float | None = None
        self._t0: float | None = None
        self._seq = 0
        self._closed = False
        self._pending = b""

    def close(self) -> None:
        self._closed = True
        with contextlib.suppress(OSError):
            self._stream.close()

    # ── iteration ──────────────────────────────────────────────

    def __iter__(self) -> Iterator[RawFrame]:
        stats = self.stats
        deadline = self._deadline
        if deadline is None and self._duration_s > 0:
            deadline = self._monotonic() + self._duration_s
            self._deadline = deadline
        try:
            fmt = self._fmt
            if fmt == "auto":
                fmt = self._sniff()
            if fmt == "beast":
                yield from self._iter_beast(deadline)
            else:
                yield from self._iter_lines(deadline)
        finally:
            stats.input_sha256 = self._hasher.hexdigest()

    def _sniff(self) -> str:
        """Read ahead until the format is known; stash bytes in ``_pending``."""
        first = self._read(1)
        if not first:
            return "lines"
        self._hasher.update(first)
        if first == b"\x1a":
            self._pending = first
            return "beast"
        line = bytearray(first)
        while not line.endswith(b"\n") and len(line) < 4096:
            chunk = self._read(1)
            if not chunk:
                break
            line += chunk
        self._pending = bytes(line)
        return "sbs" if line.lstrip().startswith(b"MSG,") else "lines"

    def _read(self, size: int) -> bytes:
        """Read up to ``size`` bytes, returning whatever one raw read gives.

        ``read1`` (when available) avoids ``BufferedReader.read`` semantics,
        which would block until ``size`` bytes arrive or the stream ends —
        that would stall deadline checks and bunch up timestamps.
        """
        try:
            read1 = getattr(self._stream, "read1", None)
            if read1 is not None:
                return cast(bytes, read1(size))
            return self._stream.read(size)
        except OSError:
            self._closed = True
            return b""

    def _next_ts(self) -> float:
        now = self._monotonic()
        if self._t0 is None:
            self._t0 = now
        return now - self._t0

    def _emit(self, data: bytes) -> RawFrame:
        self._seq += 1
        self.stats.frames += 1
        self.stats.lines += 1
        return RawFrame(ts=self._next_ts(), data=data, line_no=self._seq)

    def _iter_beast(self, deadline: float | None) -> Iterator[RawFrame]:
        stats = self.stats
        parser = _BeastParser()
        pending = self._pending
        self._pending = b""
        while not self._closed:
            if deadline is not None and self._monotonic() >= deadline:
                break
            chunk = pending or self._read(65536)
            pending = b""
            if not chunk:
                break
            self._hasher.update(chunk)
            stats.bytes_read += len(chunk)
            for payload in parser.feed(chunk):
                yield self._emit(payload)
        for payload in parser.flush():
            yield self._emit(payload)

    def _iter_lines(self, deadline: float | None) -> Iterator[RawFrame]:
        stats = self.stats
        buf = bytearray(self._pending)
        self._pending = b""
        while not self._closed:
            if deadline is not None and self._monotonic() >= deadline:
                break
            nl = buf.find(b"\n")
            if nl < 0:
                chunk = self._read(65536)
                if not chunk:
                    break
                self._hasher.update(chunk)
                stats.bytes_read += len(chunk)
                buf += chunk
                continue
            line = bytes(buf[:nl])
            del buf[: nl + 1]
            payload = _parse_text_line(line)
            if payload is None:
                if line.strip():
                    stats.malformed += 1
                continue
            yield self._emit(payload)
        if buf.strip():
            payload = _parse_text_line(bytes(buf))
            if payload is not None:
                yield self._emit(payload)
            else:
                stats.malformed += 1


# ── Connection helpers ────────────────────────────────────────


def parse_listen_addr(text: str) -> tuple[str, int]:
    """Parse ``host:port``, ``:port`` or ``port`` into ``(host, port)``."""
    text = text.strip()
    if ":" in text:
        host, _, port_s = text.rpartition(":")
    else:
        host, port_s = "127.0.0.1", text
    try:
        port = int(port_s)
    except ValueError:
        raise ValueError(f"invalid listen address {text!r}: bad port") from None
    if not (0 < port < 65536):
        raise ValueError(f"invalid listen address {text!r}: port out of range")
    return host or "127.0.0.1", port


def connect_feed(addr: str, *, timeout_s: float = 10.0) -> BinaryIO:
    """Connect to ``host:port`` and return a buffered binary stream."""
    import socket

    host, port = parse_listen_addr(addr)
    sock = socket.create_connection((host, port), timeout=timeout_s)
    sock.settimeout(None)
    return sock.makefile("rb")
