"""Detection rule registry."""

from __future__ import annotations

from spoofwatch.config import Receiver, SpoofwatchConfig
from spoofwatch.detect.base import Rule
from spoofwatch.detect.rules.altitude_jump import AltitudeJumpRule
from spoofwatch.detect.rules.crc_storm import CrcStormRule
from spoofwatch.detect.rules.flood import FloodRule
from spoofwatch.detect.rules.ghost_spawn import GhostSpawnRule
from spoofwatch.detect.rules.icao_duplicate import IcaoDuplicateRule
from spoofwatch.detect.rules.invalid_icao import InvalidIcaoRule
from spoofwatch.detect.rules.out_of_range import OutOfRangeRule
from spoofwatch.detect.rules.teleport import TeleportRule
from spoofwatch.detect.rules.velocity_mismatch import VelocityMismatchRule

__all__ = [
    "RULE_IDS",
    "TIME_BASED_RULES",
    "build_rules",
]

RULE_IDS: tuple[str, ...] = (
    "TELEPORT",
    "VELOCITY_MISMATCH",
    "ALTITUDE_JUMP",
    "ICAO_DUPLICATE",
    "OUT_OF_RANGE",
    "GHOST_SPAWN",
    "FLOOD",
    "INVALID_ICAO",
    "CRC_STORM",
)

#: Rules whose verdict depends on elapsed time; disabled when a recording has
#: no timestamps (docs/Architecture.md).
TIME_BASED_RULES: frozenset[str] = frozenset(
    {
        "TELEPORT",
        "VELOCITY_MISMATCH",
        "ALTITUDE_JUMP",
        "ICAO_DUPLICATE",
        "FLOOD",
        "CRC_STORM",
    }
)


def build_rules(
    config: SpoofwatchConfig,
    receiver: Receiver | None,
    *,
    synthetic_time: bool = False,
) -> list[Rule]:
    """Instantiate every enabled rule for this configuration."""
    rules: list[Rule] = []
    for rule_id in RULE_IDS:
        if rule_id not in config.rules:
            continue
        cfg = config.rules[rule_id]
        if not cfg.enabled:
            continue
        if synthetic_time and rule_id in TIME_BASED_RULES:
            continue
        rule: Rule
        if rule_id == "TELEPORT":
            rule = TeleportRule(cfg)
        elif rule_id == "VELOCITY_MISMATCH":
            rule = VelocityMismatchRule(cfg)
        elif rule_id == "ALTITUDE_JUMP":
            rule = AltitudeJumpRule(cfg)
        elif rule_id == "ICAO_DUPLICATE":
            rule = IcaoDuplicateRule(cfg)
        elif rule_id == "OUT_OF_RANGE":
            rule = OutOfRangeRule(cfg, receiver)
        elif rule_id == "GHOST_SPAWN":
            rule = GhostSpawnRule(cfg, receiver)
        elif rule_id == "FLOOD":
            rule = FloodRule(cfg)
        elif rule_id == "INVALID_ICAO":
            rule = InvalidIcaoRule(cfg)
        elif rule_id == "CRC_STORM":
            rule = CrcStormRule(cfg)
        else:
            continue
        rules.append(rule)
    return rules
