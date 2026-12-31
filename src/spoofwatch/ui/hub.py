"""Fan-out of dashboard events to WebSocket subscribers."""

from __future__ import annotations

import asyncio
from typing import Any

Event = dict[str, Any]


class Hub:
    """Publish/subscribe hub; each subscriber gets its own bounded queue."""

    def __init__(self, *, maxsize: int = 1000) -> None:
        self._subs: set[asyncio.Queue[Event]] = set()
        self._maxsize = maxsize

    def subscribe(self) -> asyncio.Queue[Event]:
        queue: asyncio.Queue[Event] = asyncio.Queue(maxsize=self._maxsize)
        self._subs.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[Event]) -> None:
        self._subs.discard(queue)

    def publish(self, event: Event) -> None:
        for queue in list(self._subs):
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                continue
