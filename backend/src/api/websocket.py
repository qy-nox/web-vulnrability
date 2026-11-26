import asyncio
import logging
from typing import Any

from fastapi import APIRouter, HTTPException, WebSocket
from starlette.websockets import WebSocketDisconnect

from src.api.auth import authenticate_api_key
from src.api.broadcaster import BROADCASTER

router = APIRouter()
logger = logging.getLogger(__name__)


async def _send_json(websocket: WebSocket, payload: dict[str, Any]) -> bool:
    try:
        await websocket.send_json(payload)
        return True
    except Exception:
        logger.debug("WebSocket send failed", exc_info=True)
        return False


@router.websocket("/ws/alerts")
async def alerts_socket(websocket: WebSocket) -> None:
    try:
        authenticate_api_key(websocket.query_params.get("api_key"))
    except HTTPException:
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
                if message.lower() == "ping" and not await _send_json(
                    websocket, {"event": "pong"}
                ):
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
