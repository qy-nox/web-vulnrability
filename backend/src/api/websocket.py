import asyncio

from fastapi import APIRouter, HTTPException, WebSocket
from starlette.websockets import WebSocketDisconnect

from src.api.auth import authenticate_api_key

router = APIRouter()


@router.websocket("/ws/alerts")
async def alerts_socket(websocket: WebSocket) -> None:
    try:
        authenticate_api_key(websocket.query_params.get("api_key"))
    except HTTPException:
        await websocket.close(code=4401)
        return
    await websocket.accept()
    await websocket.send_json({"event": "connected", "message": "Real-time monitoring active"})
    try:
        while True:
            await websocket.send_json({"event": "heartbeat", "message": "scanner-ready"})
            await asyncio.sleep(5)
    except WebSocketDisconnect:
        return
