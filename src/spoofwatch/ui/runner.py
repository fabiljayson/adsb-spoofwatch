"""Frame pumps that feed the detector and publish dashboard events.

Three sources share one event schema:

* ``sim``   — synthetic traffic from :func:`spoofwatch.sim.traffic.generate`,
  replayed at ``speed`` times real time.  Attacks are injected live through
  :func:`spoofwatch.sim.attacks.inject_attack_now`.
* ``file``  — a recorded AVR/hex file replayed at ``speed`` times real time.
* ``live``  — a dump1090/readsb TCP feed consumed as fast as it arrives.
"""

from __future__ import annotations

import asyncio
import random
import time
from collections import deque
from typing import Any

from spoofwatch.config import Receiver, SpoofwatchConfig
from spoofwatch.detect.base import Alert
from spoofwatch.detect.pipeline import Detector
from spoofwatch.eval.harness import MATCH_AFTER_S, alert_matches
from spoofwatch.io.live import LiveReader, connect_feed, parse_listen_addr
from spoofwatch.io.reader import FrameReader, RawFrame, open_input
from spoofwatch.report.table import evidence_text
from spoofwatch.sim.attacks import inject_attack_now
from spoofwatch.sim.traffic import ATTACK_TYPES, AttackLabel, Simulation, generate

from .hub import Event, Hub

POLL_S = 0.1
MAX_FRAMES_PER_TICK = 5000
TRAIL_POINTS = 12
SNAPSHOT_ALERTS = 100


# ── Event builders ─────────────────────────────────────────────


def _alert_event(alert: Alert, score: int, *, synthetic: bool) -> Event:
    return {
        "type": "alert",
        "ts": round(alert.ts, 3),
        "icao": alert.icao,
        "rule": alert.rule,
        "severity": alert.severity,
        "score": score,
        "reason": evidence_text(alert),
        "synthetic": synthetic,
    }


def _aircraft_events(runner: FeedRunner, sim_ts: float) -> list[Event]:
    detector = runner.detector
    rules_by_icao = runner._rules_by_icao
    labels = runner.labels
    out: list[Event] = []
    for icao, state in detector.tracker.states().items():
        fix = state.positions[-1] if state.positions else None
        vel = state.velocities[-1] if state.velocities else None
        attack = None
        for label in labels:
            if label.icao == icao and label.t_start <= sim_ts <= label.t_end:
                attack = label.type
                break
        out.append(
            {
                "type": "aircraft",
                "icao": icao,
                "callsign": state.callsign,
                "lat": fix.lat if fix else None,
                "lon": fix.lon if fix else None,
                "alt_ft": fix.alt_ft if fix else None,
                "gs_kt": vel.gs_kt if vel else None,
                "track_deg": vel.track_deg if vel else None,
                "last_seen": round(state.last_seen, 3),
                "score": detector.scorer.score_for(icao),
                "rules": sorted(rules_by_icao.get(icao, ())),
                "attack": attack,
                "trail": [
                    {"lat": p.lat, "lon": p.lon, "ts": round(p.ts, 2)}
                    for p in list(state.positions)[-TRAIL_POINTS:]
                ],
            }
        )
    return out


# ── Runner base ────────────────────────────────────────────────


class FeedRunner:
    """Owns a :class:`Detector`, the event hub and ground-truth labels."""

    source: str = ""
    synthetic: bool = False

    def __init__(self, config: SpoofwatchConfig, hub: Hub, receiver: Receiver | None) -> None:
        self.config = config
        self.hub = hub
        self.receiver = receiver
        self.detector = Detector(config, receiver)
        self.labels: list[AttackLabel] = []
        self.speed = 1.0
        self.sim_ts = 0.0
        self.state = "starting"
        self._alert_idx = 0
        self._rules_by_icao: dict[str, set[str]] = {}
        self._recent_alerts: deque[Event] = deque(maxlen=SNAPSHOT_ALERTS)
        self._final_alerts: list[Alert] | None = None
        self._started = time.monotonic()
        self.frames_emitted = 0

    # ── publishing ─────────────────────────────────────────────

    def _drain_alerts(self) -> None:
        alerts = self.detector.alerts
        while self._alert_idx < len(alerts):
            alert = alerts[self._alert_idx]
            self._alert_idx += 1
            score = self.detector.scorer.add(alert)
            self._rules_by_icao.setdefault(alert.icao, set()).add(alert.rule)
            event = _alert_event(alert, score, synthetic=self.synthetic)
            self._recent_alerts.append(event)
            self.hub.publish(event)

    def _publish_tick(self) -> None:
        self._drain_alerts()
        self.hub.publish({"type": "aircraft", "aircraft": _aircraft_events(self, self.sim_ts)})
        elapsed = max(time.monotonic() - self._started, 1e-6)
        self.hub.publish(
            {
                "type": "stats",
                "source": self.source,
                "state": self.state,
                "sim_ts": round(self.sim_ts, 2),
                "speed": self.speed,
                "frames": self.frames_emitted,
                "msg_per_s": round(self.frames_emitted / elapsed, 1),
                "aircraft": len(self.detector.tracker.states()),
                "alerts": len(self.detector.alerts),
                "synthetic": self.synthetic,
            }
        )

    def _status(self, state: str, detail: str = "") -> None:
        self.state = state
        self.hub.publish(
            {"type": "status", "state": state, "source": self.source, "detail": detail}
        )

    def snapshot(self) -> Event:
        return {
            "type": "snapshot",
            "source": self.source,
            "state": self.state,
            "synthetic": self.synthetic,
            "speed": self.speed,
            "sim_ts": round(self.sim_ts, 2),
            "receiver": (
                {"lat": self.receiver.lat, "lon": self.receiver.lon}
                if self.receiver is not None
                else None
            ),
            "aircraft": _aircraft_events(self, self.sim_ts),
            "alerts": list(self._recent_alerts),
        }

    # ── metrics ────────────────────────────────────────────────

    def _all_alerts(self) -> list[Alert]:
        if self._final_alerts is not None:
            return self._final_alerts
        return self.detector.alerts

    def metrics(self) -> dict[str, Any]:
        """Live recall/precision against injected ground-truth labels."""
        base = {
            "synthetic": self.synthetic,
            "source": self.source,
            "available": self.synthetic,
            "state": self.state,
            "frames": self.frames_emitted,
            "aircraft": len(self.detector.tracker.states()),
            "alerts": len(self._all_alerts()),
        }
        if not self.synthetic:
            return base
        now = self.sim_ts
        evaluated = [lb for lb in self.labels if lb.t_end + MATCH_AFTER_S <= now]
        pending = len(self.labels) - len(evaluated)
        detected = 0
        for label in evaluated:
            if any(alert_matches(a, label) for a in self._all_alerts()):
                detected += 1
        matched_alerts = sum(
            1 for alert in self._all_alerts() if any(alert_matches(alert, lb) for lb in evaluated)
        )
        total_alerts = len(self._all_alerts())
        attack_icaos = {lb.icao for lb in self.labels}
        clean_icaos = [icao for icao in self.detector.tracker.states() if icao not in attack_icaos]
        alerted_icaos = {a.icao for a in self._all_alerts()}
        clean_flagged = sum(1 for icao in clean_icaos if icao in alerted_icaos)
        return {
            **base,
            "labels_total": len(self.labels),
            "labels_evaluated": len(evaluated),
            "labels_detected": detected,
            "labels_pending": pending,
            "recall": round(detected / len(evaluated), 4) if evaluated else None,
            "precision": round(matched_alerts / total_alerts, 4) if total_alerts else None,
            "clean_aircraft": len(clean_icaos),
            "clean_aircraft_flagged": clean_flagged,
        }

    # ── lifecycle ──────────────────────────────────────────────

    async def run(self) -> None:
        raise NotImplementedError

    def warmup(self) -> None:
        """Blocking pre-work (e.g. scenario generation) run off the event loop."""

    async def aclose(self) -> None:
        pass


# ── Recorded sources (sim + file) ──────────────────────────────


class RecordedRunner(FeedRunner):
    """Paces a timestamped frame sequence at ``speed`` times real time."""

    def _next_raw(self) -> RawFrame | None:
        raise NotImplementedError

    async def run(self) -> None:
        self._status("running")
        first = self._next_raw()
        if first is None:
            self._status("ended", "no frames")
            return
        pending: RawFrame | None = first
        assert pending is not None
        self.sim_ts = pending.ts
        last_real = time.monotonic()
        tick = 0
        try:
            while pending is not None:
                now = time.monotonic()
                dt = min(now - last_real, 1.0)
                last_real = now
                target = self.sim_ts + dt * self.speed
                processed = 0
                while pending is not None and pending.ts <= target:
                    self.detector.process(pending)
                    self.sim_ts = pending.ts
                    self.frames_emitted += 1
                    processed += 1
                    if processed >= MAX_FRAMES_PER_TICK:
                        break
                    pending = self._next_raw()
                tick += 1
                if tick % 2 == 0 or pending is None:
                    self._publish_tick()
                if pending is None and processed == 0:
                    break
                await asyncio.sleep(POLL_S)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._status("error", str(exc))
            return
        self._final_alerts = self.detector.finalize()
        self._drain_alerts()
        self._status("ended")
        self._publish_tick()


class SimRunner(RecordedRunner):
    """Synthetic traffic with on-demand attack injection."""

    source = "sim"
    synthetic = True

    def __init__(
        self,
        config: SpoofwatchConfig,
        hub: Hub,
        receiver: Receiver | None,
        *,
        seed: int,
        aircraft_count: int,
        minutes: float,
        speed: float,
    ) -> None:
        super().__init__(config, hub, receiver)
        self.seed = seed
        self.aircraft_count = aircraft_count
        self.minutes = minutes
        self.speed = speed
        self._sim: Simulation | None = None
        self._pending: list[Any] = []
        self._idx = 0
        self._next_seq = 1
        self._inject_rng = random.Random(seed ^ 0x1CE)  # noqa: S311 - deterministic sim RNG

    def warmup(self) -> None:
        self._load_sim()

    def _load_sim(self) -> None:
        if self._sim is not None:
            return
        self._sim = generate(
            seed=self.seed,
            minutes=self.minutes,
            aircraft_count=self.aircraft_count,
            attack_types=(),
            receiver=self.receiver or self.config.receiver,
        )
        self._pending = sorted(self._sim.frames, key=lambda f: (f.ts, f.seq))
        self._next_seq = max((f.seq for f in self._pending), default=0) + 1

    def _next_raw(self) -> RawFrame | None:
        self._load_sim()
        if self._idx >= len(self._pending):
            return None
        frame = self._pending[self._idx]
        self._idx += 1
        return RawFrame(ts=frame.ts, data=frame.data, line_no=self._idx)

    def inject(self, attack_type: str) -> AttackLabel:
        """Inject ``attack_type`` starting just after the current sim time."""
        self._load_sim()
        if self._sim is None or not self._pending:
            raise RuntimeError("simulation not started")
        if attack_type not in ATTACK_TYPES:
            allowed = ", ".join(ATTACK_TYPES)
            raise ValueError(f"unknown attack type {attack_type!r} (expected one of: {allowed})")
        sim_end = self._pending[-1].ts
        t_start = self.sim_ts + 1.0
        t_end = min(t_start + 45.0, sim_end - 1.0)
        if t_end - t_start < 5.0:
            raise RuntimeError("simulation is too short to inject another attack")
        # Only the unconsumed tail is rewritten; frames before _idx were
        # already emitted and must keep their positions in the list.
        tail = self._pending[self._idx :]
        injected, label = inject_attack_now(
            tail,
            self._sim.aircraft,
            attack_type,
            self._inject_rng,
            self.receiver or self.config.receiver,
            t_start,
            t_end,
            seq_start=self._next_seq,
        )
        injected.sort(key=lambda f: (f.ts, f.seq))
        self._pending[self._idx :] = injected
        self._next_seq = max((f.seq for f in self._pending), default=0) + 1
        self.labels.append(label)
        self.hub.publish(
            {
                "type": "attack",
                "attack": label.type,
                "icao": label.icao,
                "t_start": round(label.t_start, 2),
                "t_end": round(label.t_end, 2),
            }
        )
        return label


class FileRunner(RecordedRunner):
    """Replay a recorded frame file at ``speed`` times real time."""

    source = "file"

    def __init__(
        self,
        config: SpoofwatchConfig,
        hub: Hub,
        receiver: Receiver | None,
        path: str,
        *,
        speed: float,
        max_file_mb: float,
    ) -> None:
        super().__init__(config, hub, receiver)
        self.path = path
        self.speed = speed
        self.max_file_mb = max_file_mb
        self._reader: FrameReader | None = None
        self._iterator: Any = None

    def _next_raw(self) -> RawFrame | None:
        if self._reader is None:
            stream = open_input(self.path, max_file_mb=self.max_file_mb)
            self._reader = FrameReader(stream)
        if self._iterator is None:
            self._iterator = iter(self._reader)
        return next(self._iterator, None)


# ── Live TCP source ────────────────────────────────────────────


class LiveRunner(FeedRunner):
    """Consume a dump1090/readsb TCP feed as fast as frames arrive."""

    source = "live"

    def __init__(
        self,
        config: SpoofwatchConfig,
        hub: Hub,
        receiver: Receiver | None,
        listen: str,
        *,
        input_format: str,
    ) -> None:
        super().__init__(config, hub, receiver)
        self.listen = listen
        self.input_format = input_format
        self._reader: LiveReader | None = None

    async def run(self) -> None:
        try:
            stream = await asyncio.to_thread(connect_feed, self.listen)
            self._reader = LiveReader(stream, self.input_format)
        except Exception as exc:
            self._status("error", str(exc))
            return
        self._status("running")
        iterator = iter(self._reader)
        last_publish = 0.0
        try:
            while True:
                raw = await asyncio.to_thread(next, iterator, None)
                if raw is None:
                    break
                self.detector.process(raw)
                self.sim_ts = raw.ts
                self.frames_emitted += 1
                now = time.monotonic()
                if now - last_publish >= 0.2:
                    last_publish = now
                    self._publish_tick()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._status("error", str(exc))
            return
        finally:
            if self._reader is not None:
                self._reader.close()
        self._final_alerts = self.detector.finalize()
        self._drain_alerts()
        self._status("ended")
        self._publish_tick()


# ── Factory ────────────────────────────────────────────────────


def make_runner(
    source: str,
    config: SpoofwatchConfig,
    hub: Hub,
    receiver: Receiver | None,
    **kwargs: Any,
) -> FeedRunner:
    kwargs.pop("receiver", None)  # resolved receiver is passed explicitly
    if source == "sim":
        return SimRunner(
            config,
            hub,
            receiver,
            seed=int(kwargs.get("seed", 42)),
            aircraft_count=int(kwargs.get("aircraft", 16)),
            minutes=float(kwargs.get("minutes", 10.0)),
            speed=float(kwargs.get("speed", 4.0)),
        )
    if source == "file":
        path = kwargs.get("file")
        if not path:
            raise ValueError("file source requires a file path")
        return FileRunner(
            config,
            hub,
            receiver,
            str(path),
            speed=float(kwargs.get("speed", 10.0)),
            max_file_mb=float(kwargs.get("max_file_mb") or config.limits.get("max_file_mb", 512.0)),
        )
    if source == "live":
        listen = kwargs.get("listen")
        if not listen:
            raise ValueError("live source requires --listen host:port")
        parse_listen_addr(str(listen))  # validate early
        return LiveRunner(
            config, hub, receiver, str(listen), input_format=str(kwargs.get("input_format", "auto"))
        )
    raise ValueError(f"unknown source {source!r} (expected sim, file or live)")
