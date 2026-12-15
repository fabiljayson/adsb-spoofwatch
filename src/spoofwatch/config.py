"""Typed configuration loading for SpoofWatch.

Reads ``spoofwatch.toml`` (or ``$SPOOFWATCH_CONFIG``) with ``tomllib`` — no code
execution, no secrets. Environment variables listed in docs/Deployment.md override
file values; they are names only and never carry credentials.
"""

from __future__ import annotations

import hashlib
import os
import tomllib
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import UnionType
from typing import Any

__all__ = [
    "DEFAULT_CONFIG_NAME",
    "ConfigError",
    "Receiver",
    "RuleConfig",
    "SpoofwatchConfig",
    "load_config",
]

DEFAULT_CONFIG_NAME = "spoofwatch.toml"


class ConfigError(ValueError):
    """Raised when the configuration file is missing, unreadable or invalid."""


@dataclass(frozen=True, slots=True)
class Receiver:
    """Receiver position in decimal degrees."""

    lat: float
    lon: float

    def __post_init__(self) -> None:
        if not (-90.0 <= self.lat <= 90.0):
            raise ConfigError(f"receiver latitude {self.lat} out of range [-90, 90]")
        if not (-180.0 <= self.lon <= 180.0):
            raise ConfigError(f"receiver longitude {self.lon} out of range [-180, 180]")


@dataclass(frozen=True, slots=True)
class RuleConfig:
    """Thresholds for a single detection rule."""

    name: str
    enabled: bool
    version: str
    params: dict[str, Any] = field(default_factory=dict)

    def float_param(self, key: str) -> float:
        try:
            return float(self.params[key])
        except (KeyError, TypeError, ValueError) as exc:
            raise ConfigError(
                f"rule {self.name}: missing or non-numeric threshold {key!r}"
            ) from exc


@dataclass(frozen=True, slots=True)
class SpoofwatchConfig:
    """Fully validated configuration."""

    receiver: Receiver
    limits: dict[str, float]
    tracker: dict[str, float]
    rules: dict[str, RuleConfig]
    source_path: Path | None = None
    sha256: str = ""

    def rule(self, name: str) -> RuleConfig:
        try:
            return self.rules[name]
        except KeyError as exc:
            raise ConfigError(f"unknown rule {name!r}") from exc


def _require(table: dict[str, Any], key: str, kind: type | UnionType, where: str) -> Any:
    if key not in table:
        raise ConfigError(f"{where}: missing required key {key!r}")
    value = table[key]
    if isinstance(value, bool) or not isinstance(value, kind):
        raise ConfigError(f"{where}: key {key!r} has the wrong type ({type(value).__name__})")
    return value


def _number_map(table: dict[str, Any], where: str) -> dict[str, float]:
    out: dict[str, float] = {}
    for key, value in table.items():
        if isinstance(value, bool) or not isinstance(value, int | float):
            raise ConfigError(f"{where}.{key}: expected a number, got {value!r}")
        out[key] = float(value)
    return out


def parse_receiver(text: str) -> Receiver:
    """Parse ``lat,lon`` as two floats with range checks."""
    parts = [p.strip() for p in text.split(",")]
    if len(parts) != 2:
        raise ConfigError(f"receiver must be 'lat,lon', got {text!r}")
    try:
        lat = float(parts[0])
        lon = float(parts[1])
    except ValueError as exc:
        raise ConfigError(f"receiver must be two numbers, got {text!r}") from exc
    return Receiver(lat=lat, lon=lon)


def load_config(path: str | Path | None = None) -> SpoofwatchConfig:
    """Load and validate the TOML configuration.

    Resolution order: explicit ``path`` argument, ``$SPOOFWATCH_CONFIG``, then
    ``spoofwatch.toml`` in the current working directory.
    """
    env_path = os.environ.get("SPOOFWATCH_CONFIG")
    if path is not None:
        candidate = Path(path)
    elif env_path:
        candidate = Path(env_path)
    else:
        candidate = Path(DEFAULT_CONFIG_NAME)

    if not candidate.is_file():
        raise ConfigError(
            f"config file not found: {candidate} (set SPOOFWATCH_CONFIG or pass --config)"
        )

    raw = candidate.read_bytes()
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise ConfigError(f"invalid TOML in {candidate}: {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigError(f"{candidate}: top level must be a table")

    receiver_data = data.get("receiver")
    if not isinstance(receiver_data, dict):
        raise ConfigError("missing [receiver] table")
    receiver = Receiver(
        lat=float(_require(receiver_data, "lat", int | float, "[receiver]")),
        lon=float(_require(receiver_data, "lon", int | float, "[receiver]")),
    )

    env_receiver = os.environ.get("SPOOFWATCH_RECEIVER")
    if env_receiver:
        receiver = parse_receiver(env_receiver)

    limits_data = data.get("limits")
    tracker_data = data.get("tracker")
    rules_data = data.get("rules")
    if not isinstance(limits_data, dict):
        raise ConfigError("missing [limits] table")
    if not isinstance(tracker_data, dict):
        raise ConfigError("missing [tracker] table")
    if not isinstance(rules_data, dict):
        raise ConfigError("missing [rules] table")

    rules: dict[str, RuleConfig] = {}
    for name, rule_data in rules_data.items():
        if not isinstance(rule_data, dict):
            raise ConfigError(f"[rules.{name}] must be a table")
        enabled = rule_data.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ConfigError(f"[rules.{name}].enabled must be a boolean")
        version = rule_data.get("version", "1.0")
        if not isinstance(version, str):
            raise ConfigError(f"[rules.{name}].version must be a string")
        params = {
            k: v
            for k, v in rule_data.items()
            if k not in {"enabled", "version"} and isinstance(v, int | float | str | bool | list)
        }
        rules[name] = RuleConfig(name=name, enabled=enabled, version=version, params=dict(params))

    sha256 = hashlib.sha256(raw).hexdigest()
    return SpoofwatchConfig(
        receiver=receiver,
        limits=_number_map(limits_data, "limits"),
        tracker=_number_map(tracker_data, "tracker"),
        rules=rules,
        source_path=candidate.resolve(),
        sha256=sha256,
    )


def with_receiver(config: SpoofwatchConfig, receiver: Receiver | None) -> SpoofwatchConfig:
    """Return `config` with the receiver replaced when `receiver` is given."""
    if receiver is None:
        return config
    return replace(config, receiver=receiver)
