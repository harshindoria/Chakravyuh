"""WebSocket connection manager. publish() never raises."""
import logging

from fastapi import WebSocket

from . import db

log = logging.getLogger("chakravyuh.broadcast")


class ConnectionManager:
    def __init__(self) -> None:
        self.active: set[WebSocket] = set()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.active.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self.active.discard(ws)

    async def send(self, ws: WebSocket, type_: str, data: dict) -> None:
        await ws.send_json({"type": type_, "ts": db.now_iso(), "data": data})

    async def publish(self, type_: str, data: dict) -> None:
        msg = {"type": type_, "ts": db.now_iso(), "data": data}
        for ws in list(self.active):
            try:
                await ws.send_json(msg)
            except Exception:  # client gone — swallow
                self.disconnect(ws)


manager = ConnectionManager()


async def publish(type_: str, data: dict) -> None:
    try:
        await manager.publish(type_, data)
    except Exception as e:  # never raise
        log.warning("publish failed: %s", e)


async def publish_stats() -> None:
    try:
        await publish("stats", db.get_stats())
    except Exception as e:
        log.warning("stats publish failed: %s", e)
