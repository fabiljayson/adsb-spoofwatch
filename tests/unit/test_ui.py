"""Tests for the web dashboard backend (requires the ``ui`` extra)."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

fastapi = pytest.importorskip("fastapi")
pytest.importorskip("httpx2")

from fastapi.testclient import TestClient  # noqa: E402

from spoofwatch.config import load_config  # noqa: E402
from spoofwatch.sim.traffic import avr_text, generate  # noqa: E402
from spoofwatch.ui.app import create_app  # noqa: E402


def _config():
    return load_config(None)


def _sim_app(**kwargs):
    return create_app(_config(), source="sim", **{"seed": 7, "aircraft": 4, "minutes": 1.0, "speed": 200.0, **kwargs})


# ── REST endpoints ─────────────────────────────────────────────


def test_rules_endpoint() -> None:
    with TestClient(_sim_app()) as client:
        rules = client.get("/api/rules").json()
    assert len(rules) == 9
    names = {r["name"] for r in rules}
    assert "TELEPORT" in names and "CRC_STORM" in names
    for rule in rules:
        assert rule["enabled"] is True
        assert rule["version"]
        assert isinstance(rule["description"], str)


def test_attacks_endpoint() -> None:
    with TestClient(_sim_app()) as client:
        attacks = client.get("/api/attacks").json()
    assert attacks == [
        "TELEPORT",
        "ICAO_DUPLICATE",
        "GHOST_SPAWN",
        "ALTITUDE_JUMP",
        "FLOOD",
        "INVALID_ICAO",
    ]


def test_status_and_metrics_shape() -> None:
    with TestClient(_sim_app()) as client:
        status = client.get("/api/status").json()
        metrics = client.get("/api/metrics").json()
    assert status["source"] == "sim"
    assert status["synthetic"] is True
    assert metrics["synthetic"] is True
    assert metrics["available"] is True
    for key in (
        "labels_total",
        "labels_evaluated",
        "labels_detected",
        "recall",
        "precision",
        "clean_aircraft",
        "clean_aircraft_flagged",
    ):
        assert key in metrics


def test_sim_inject_valid_and_invalid() -> None:
    with TestClient(_sim_app()) as client:
        ok = client.post("/api/sim/inject", json={"type": "GHOST_SPAWN"})
        assert ok.status_code == 200
        body = ok.json()
        assert body["ok"] is True
        assert body["attack"] == "GHOST_SPAWN"
        assert body["icao"]
        bad = client.post("/api/sim/inject", json={"type": "NOT_AN_ATTACK"})
        assert bad.status_code == 400


def test_sim_start_restarts() -> None:
    with TestClient(_sim_app()) as client:
        res = client.post(
            "/api/sim/start", json={"seed": 99, "aircraft": 3, "minutes": 0.5, "speed": 100.0}
        )
        assert res.status_code == 200
        bad = client.post("/api/sim/start", json={"aircraft": 0})
        assert bad.status_code == 400
        bad2 = client.post("/api/sim/start", json={"minutes": -1})
        assert bad2.status_code == 400


def test_inject_rejected_for_file_source(tmp_path: Path) -> None:
    sim = generate(
        seed=3,
        minutes=0.2,
        aircraft_count=2,
        attack_types=(),
        receiver=_config().receiver,
    )
    avr = tmp_path / "tiny.avr"
    avr.write_text(avr_text(sim), encoding="utf-8")
    app = create_app(_config(), source="file", file=str(avr), speed=500.0)
    with TestClient(app) as client:
        res = client.post("/api/sim/inject", json={"type": "TELEPORT"})
        assert res.status_code == 409
        res2 = client.post("/api/sim/start", json={"seed": 1})
        assert res2.status_code == 409


# ── WebSocket stream ───────────────────────────────────────────

SNAPSHOT_KEYS = {
    "type",
    "source",
    "state",
    "synthetic",
    "speed",
    "sim_ts",
    "receiver",
    "aircraft",
    "alerts",
}
AIRCRAFT_KEYS = {
    "type",
    "icao",
    "callsign",
    "lat",
    "lon",
    "alt_ft",
    "gs_kt",
    "track_deg",
    "last_seen",
    "score",
    "rules",
    "attack",
    "trail",
}
ALERT_KEYS = {"type", "ts", "icao", "rule", "severity", "score", "reason", "synthetic"}
KNOWN_TYPES = {"snapshot", "aircraft", "alert", "stats", "status", "attack", "reset"}


def test_websocket_stream_schema() -> None:
    with TestClient(_sim_app()) as client:
        with client.websocket_connect("/ws/stream") as ws:
            first = ws.receive_json()
            assert first["type"] == "snapshot"
            assert SNAPSHOT_KEYS <= set(first)
            assert first["receiver"]["lat"] == pytest.approx(3.7226, abs=0.01)
            for ac in first["aircraft"]:
                assert AIRCRAFT_KEYS <= set(ac)
            for al in first["alerts"]:
                assert ALERT_KEYS <= set(al)

            seen: set[str] = set()
            deadline = time.time() + 8
            while time.time() < deadline and "stats" not in seen:
                msg = ws.receive_json()
                assert msg["type"] in KNOWN_TYPES
                seen.add(msg["type"])
                if msg["type"] == "aircraft":
                    for ac in msg["aircraft"]:
                        assert AIRCRAFT_KEYS <= set(ac)
                if msg["type"] == "alert":
                    assert ALERT_KEYS <= set(msg)
                    assert msg["severity"] in ("low", "medium", "high")
                    assert isinstance(msg["reason"], str) and msg["reason"]
            assert "aircraft" in seen
            assert "stats" in seen


def test_websocket_receives_alert_after_inject() -> None:
    with TestClient(_sim_app(minutes=2.0)) as client:
        client.post("/api/sim/inject", json={"type": "GHOST_SPAWN"})
        with client.websocket_connect("/ws/stream") as ws:
            ws.receive_json()  # snapshot
            deadline = time.time() + 10
            got_alert = False
            while time.time() < deadline and not got_alert:
                msg = ws.receive_json()
                if msg["type"] == "alert":
                    assert ALERT_KEYS <= set(msg)
                    assert msg["synthetic"] is True
                    got_alert = True
            assert got_alert, "expected a detection alert after GHOST_SPAWN injection"
