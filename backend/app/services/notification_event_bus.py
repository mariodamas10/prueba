from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import AsyncIterator

from app.schemas.notifications import NotificationEventRead


class NotificationEventBus:
    def __init__(self, max_events: int = 200) -> None:
        self._events: deque[NotificationEventRead] = deque(maxlen=max_events)
        self._subscribers: set[asyncio.Queue[NotificationEventRead]] = set()

    def snapshot(self, limit: int = 100) -> list[NotificationEventRead]:
        return list(self._events)[-limit:][::-1]

    async def publish(self, event: NotificationEventRead) -> None:
        self._events.append(event)
        stale: list[asyncio.Queue[NotificationEventRead]] = []
        for queue in self._subscribers:
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                stale.append(queue)
        for queue in stale:
            self._subscribers.discard(queue)

    async def subscribe(self) -> AsyncIterator[NotificationEventRead]:
        queue: asyncio.Queue[NotificationEventRead] = asyncio.Queue(maxsize=100)
        self._subscribers.add(queue)
        try:
            while True:
                yield await queue.get()
        finally:
            self._subscribers.discard(queue)


notification_event_bus = NotificationEventBus()
