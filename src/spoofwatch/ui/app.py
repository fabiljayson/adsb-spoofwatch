"""FastAPI application serving the SpoofWatch live dashboard."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from spoofwatch.config import Receiver, SpoofwatchConfig, parse_receiver
from spoofwatch.sim.traffic import ATTACK_TYPES

from .hub import Hub
from .runner import FeedRunner, SimRunner, make_runner

STATIC_DIR = Path(__file__).resolve().parent / "static"


class SimStartBody(BaseModel):
    seed: int | None = None
    aircraft: int | None = None
    minutes: float | None = None
    speed: float | None = None
    receiver: str | None = None


class InjectBody(BaseModel):
    type: str


RULE_DESCRIPTIONS: dict[str, str] = {
    "TELEPORT": "Position jumps imply impossible ground speed between fixes.",
    "VELOCITY_MISMATCH": "Reported velocity disagrees with the observed track.",
    "ALTITUDE_JUMP": "Barometric altitude changes faster than any airframe can.",
    "ICAO_DUPLICATE": "Two widely separated positions claim the same ICAO address.",
    "OUT_OF_RANGE": "Reported position lies beyond the plausible receiver range.",
    "GHOST_SPAWN": "An aircraft appears already airborne with no prior history.",
    "FLOOD": "One ICAO emits position messages far above the normal rate.",
    "INVALID_ICAO": "ICAO address is reserved, unallocated or malformed.",
    "CRC_STORM": "Sustained CRC failures indicate spoofed or corrupted RF frames.",
}


async def _start_runner(state: DashboardState, runner: FeedRunner) -> None:
    old_task = state.task
    state.runner = runner
    state.task = asyncio.create_task(runner.run())
    if old_task is not None:
        old_task.cancel()
        with suppress(asyncio.CancelledError):
            await old_task
    state.hub.publish({"type": "reset", "source": runner.source})


class DashboardState:
    def __init__(self, config: SpoofwatchConfig, source: str, kwargs: dict[str, Any]) -> None:
        self.config = config
        self.source = source
        self.kwargs = kwargs
        self.hub = Hub()
        self.runner: FeedRunner | None = None
        self.task: asyncio.Task[None] | None = None

    async def start(self) -> None:
        runner = make_runner(
            self.source,
            self.config,
            self.hub,
            self._receiver(),
            **{k: v for k, v in self.kwargs.items() if k != "receiver"},
        )
        await asyncio.to_thread(runner.warmup)
        await _start_runner(self, runner)

    def _receiver(self) -> Receiver | None:
        text = self.kwargs.get("receiver")
        if text:
            return parse_receiver(str(text))
        return self.config.receiver


def create_app(
    config: SpoofwatchConfig,
    *,
    source: str = "sim",
    file: str | None = None,
    listen: str | None = None,
    input_format: str = "auto",
    seed: int = 42,
    aircraft: int = 16,
    minutes: float = 10.0,
    speed: float = 4.0,
    receiver: str | None = None,
) -> FastAPI:
    """Build the dashboard ASGI app.  ``source`` is ``sim``, ``file`` or ``live``."""
    kwargs: dict[str, Any] = {
        "seed": seed,
        "aircraft": aircraft,
        "minutes": minutes,
        "speed": speed,
        "receiver": receiver,
    }
    if source == "file":
        if not file:
            raise ValueError("file source requires --file PATH")
        kwargs["file"] = file
    if source == "live":
        if not listen:
            raise ValueError("live source requires --listen host:port")
        kwargs["listen"] = listen
        kwargs["input_format"] = input_format

    state = DashboardState(config, source, kwargs)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        await state.start()
        yield
        if state.task is not None:
            state.task.cancel()
            with suppress(asyncio.CancelledError):
                await state.task
        if state.runner is not None:
            await state.runner.aclose()

    app = FastAPI(title="SpoofWatch Dashboard", lifespan=lifespan)
    app.state.dashboard = state

    @app.get("/api/rules")
    async def api_rules() -> list[dict[str, Any]]:
        return [
            {
                "name": name,
                "enabled": rcfg.enabled,
                "version": rcfg.version,
                "params": rcfg.params,
                "description": RULE_DESCRIPTIONS.get(name, ""),
            }
            for name, rcfg in sorted(config.rules.items())
        ]

    @app.get("/api/attacks")
    async def api_attacks() -> list[str]:
        return list(ATTACK_TYPES)

    @app.get("/api/status")
    async def api_status() -> dict[str, Any]:
        runner = state.runner
        return {
            "source": state.source,
            "state": runner.state if runner else "idle",
            "synthetic": runner.synthetic if runner else state.source == "sim",
            "sim_ts": round(runner.sim_ts, 2) if runner else 0.0,
            "speed": runner.speed if runner else 1.0,
            "frames": runner.frames_emitted if runner else 0,
        }

    @app.get("/api/metrics")
    async def api_metrics() -> dict[str, Any]:
        runner = state.runner
        if runner is None:
            return {"synthetic": state.source == "sim", "available": False}
        return runner.metrics()

    @app.post("/api/sim/start")
    async def api_sim_start(body: SimStartBody) -> dict[str, Any]:
        if state.source != "sim":
            raise HTTPException(status_code=409, detail="sim control only available for sim source")
        overrides = {k: v for k, v in body.model_dump().items() if v is not None}
        if "receiver" in overrides:
            try:
                parse_receiver(str(overrides["receiver"]))
            except Exception as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        if overrides.get("aircraft") is not None and overrides["aircraft"] < 1:
            raise HTTPException(status_code=400, detail="aircraft must be >= 1")
        if overrides.get("minutes") is not None and overrides["minutes"] <= 0:
            raise HTTPException(status_code=400, detail="minutes must be positive")
        if overrides.get("speed") is not None and overrides["speed"] <= 0:
            raise HTTPException(status_code=400, detail="speed must be positive")
        state.kwargs.update(overrides)
        runner = make_runner(
            "sim",
            state.config,
            state.hub,
            state._receiver(),
            **{k: v for k, v in state.kwargs.items() if k != "receiver"},
        )
        await asyncio.to_thread(runner.warmup)
        await _start_runner(state, runner)
        return {"ok": True, "source": "sim", "state": "running"}

    @app.post("/api/sim/inject")
    async def api_sim_inject(body: InjectBody) -> dict[str, Any]:
        runner = state.runner
        if not isinstance(runner, SimRunner):
            raise HTTPException(status_code=409, detail="injection only available for sim source")
        if body.type not in ATTACK_TYPES:
            raise HTTPException(
                status_code=400,
                detail=f"unknown attack type {body.type!r}; expected one of: "
                + ", ".join(ATTACK_TYPES),
            )
        try:
            label = runner.inject(body.type)
        except (RuntimeError, ValueError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {
            "ok": True,
            "attack": label.type,
            "icao": label.icao,
            "t_start": round(label.t_start, 2),
            "t_end": round(label.t_end, 2),
        }

    @app.websocket("/ws/stream")
    async def ws_stream(ws: WebSocket) -> None:
        await ws.accept()
        queue = state.hub.subscribe()
        runner = state.runner
        try:
            if runner is not None:
                await ws.send_json(runner.snapshot())
            while True:
                event = await queue.get()
                await ws.send_json(event)
        except WebSocketDisconnect:
            pass
        finally:
            state.hub.unsubscribe(queue)

    if STATIC_DIR.is_dir() and (STATIC_DIR / "index.html").exists():
        app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="static")

    return app
