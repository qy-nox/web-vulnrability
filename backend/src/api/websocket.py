import asyncio
import logging
import secrets
import time
from typing import Any

from fastapi import APIRouter, Depends, WebSocket
from starlette.websockets import WebSocketDisconnect

from src.api.auth import Principal, require_auth
from src.api.broadcaster import BROADCASTER
from src.api.rate_limit import enforce_rate_limit

router = APIRouter()
logger = logging.getLogger(__name__)
_TICKET_TTL_SECONDS = 30.0
_websocket_tickets: dict[str, float] = {}


@router.post("/api/v1/ws-ticket")
async def create_websocket_ticket(
    _: None = Depends(enforce_rate_limit),
    _principal: Principal = Depends(require_auth),
) -> dict[str, str]:
    now = time.monotonic()
    expired_tickets = [
        ticket for ticket, expires_at in _websocket_tickets.items() if expires_at <= now
    ]
    for ticket in expired_tickets:
        del _websocket_tickets[ticket]

    ticket = secrets.token_urlsafe(32)
    _websocket_tickets[ticket] = now + _TICKET_TTL_SECONDS
    return {"ticket": ticket}


async def _send_json(websocket: WebSocket, payload: dict[str, Any]) -> bool:
    try:
        await websocket.send_json(payload)
        return True
    except Exception:
        logger.debug("WebSocket send failed", exc_info=True)
        return False


@router.websocket("/ws/alerts")
async def alerts_socket(websocket: WebSocket) -> None:
    ticket = websocket.query_params.get("ticket")
    expires_at = _websocket_tickets.pop(ticket, None) if ticket else None
    if expires_at is None or expires_at <= time.monotonic():
        await websocket.close(code=4401)
        return

    await websocket.accept()
    queue = BROADCASTER.subscribe()
    event_task = asyncio.create_task(queue.get())
    receive_task = asyncio.create_task(websocket.receive_text())
    try:
        if not await _send_json(websocket, {"event": "connected"}):
            return
        while True:
            done, _ = await asyncio.wait(
                {event_task, receive_task},
                timeout=20,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if not done:
                if not await _send_json(websocket, {"event": "heartbeat"}):
                    return
                continue
            if event_task in done:
                if not await _send_json(websocket, event_task.result()):
                    return
                event_task = asyncio.create_task(queue.get())
            if receive_task in done:
                try:
                    message = receive_task.result()
                except WebSocketDisconnect:
                    return
                if message.lower() == "ping" and not await _send_json(websocket, {"event": "pong"}):
                    return
                receive_task = asyncio.create_task(websocket.receive_text())
    except WebSocketDisconnect:
        return
    except Exception:
        logger.exception("WebSocket connection failed")
    finally:
        event_task.cancel()
        receive_task.cancel()
        BROADCASTER.unsubscribe(queue)
