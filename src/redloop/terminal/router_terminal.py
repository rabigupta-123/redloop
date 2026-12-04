"""FastAPI Router for Real Interactive Terminal Sessions.

Endpoints:
- POST   /api/terminal/sessions
- GET    /api/terminal/sessions
- GET    /api/terminal/sessions/{session_id}
- DELETE /api/terminal/sessions/{session_id}
- POST   /api/terminal/sessions/{session_id}/resize
- POST   /api/terminal/sessions/{session_id}/signal
- POST   /api/terminal/sessions/{session_id}/write
- WS     /api/terminal/ws/{session_id}
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Dict, Optional

from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field

from redloop.terminal.pty_session import (
    TerminalSession,
    TerminalSessionManager,
    get_terminal_session_manager,
)

logger = logging.getLogger("redloop.terminal.router")

terminal_router = APIRouter(prefix="/api/terminal", tags=["Terminal"])


class CreateSessionRequest(BaseModel):
    name: str = "Terminal"
    shell: Optional[str] = None
    cols: int = Field(default=80, ge=20, le=500)
    rows: int = Field(default=24, ge=5, le=200)
    cwd: Optional[str] = None


class ResizeRequest(BaseModel):
    cols: int = Field(ge=20, le=500)
    rows: int = Field(ge=5, le=200)


class SignalRequest(BaseModel):
    signal: str = "SIGINT"


class WriteRequest(BaseModel):
    data: str


@terminal_router.post("/sessions")
async def create_terminal_session(req: CreateSessionRequest):
    manager = get_terminal_session_manager()
    session = manager.create_session(
        name=req.name,
        shell=req.shell,
        cols=req.cols,
        rows=req.rows,
        cwd=req.cwd,
    )
    return {
        "status": "created",
        "session": session.to_dict(),
    }


@terminal_router.get("/sessions")
async def list_terminal_sessions():
    manager = get_terminal_session_manager()
    return {
        "sessions": manager.list_sessions(),
    }


@terminal_router.get("/sessions/{session_id}")
async def get_terminal_session(session_id: str):
    manager = get_terminal_session_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")
    return {"session": session.to_dict()}


@terminal_router.delete("/sessions/{session_id}")
async def close_terminal_session(session_id: str):
    manager = get_terminal_session_manager()
    closed = manager.close_session(session_id)
    if not closed:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")
    return {"status": "closed", "session_id": session_id}


@terminal_router.post("/sessions/{session_id}/resize")
async def resize_terminal_session(session_id: str, req: ResizeRequest):
    manager = get_terminal_session_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")
    session.resize(cols=req.cols, rows=req.rows)
    return {"status": "resized", "cols": req.cols, "rows": req.rows}


@terminal_router.post("/sessions/{session_id}/signal")
async def signal_terminal_session(session_id: str, req: SignalRequest):
    manager = get_terminal_session_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")
    session.send_signal(req.signal)
    return {"status": "signal_sent", "signal": req.signal}


@terminal_router.post("/sessions/{session_id}/write")
async def write_to_terminal_session(session_id: str, req: WriteRequest):
    manager = get_terminal_session_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")
    session.write(req.data)
    return {"status": "written", "bytes": len(req.data)}


@terminal_router.websocket("/ws/{session_id}")
async def terminal_websocket_endpoint(websocket: WebSocket, session_id: str):
    manager = get_terminal_session_manager()
    session = manager.get_session(session_id)
    if not session:
        await websocket.close(code=1008, reason="Terminal session not found")
        return

    await websocket.accept()

    loop = asyncio.get_running_loop()
    out_queue = session.subscribe(loop)

    async def _send_output():
        try:
            while session.is_alive:
                chunk = await out_queue.get()
                await websocket.send_text(json.dumps({"type": "stdout", "data": chunk}))
        except (WebSocketDisconnect, asyncio.CancelledError):
            pass
        except Exception as e:
            logger.debug("Error streaming terminal output: %s", e)

    send_task = asyncio.create_task(_send_output())

    try:
        while True:
            raw_msg = await websocket.receive_text()
            try:
                msg = json.loads(raw_msg)
            except Exception:
                # Raw input string
                msg = {"type": "stdin", "data": raw_msg}

            msg_type = msg.get("type", "stdin")
            if msg_type == "stdin":
                data = msg.get("data", "")
                if data:
                    session.write(data)
            elif msg_type == "resize":
                cols = int(msg.get("cols", session.cols))
                rows = int(msg.get("rows", session.rows))
                session.resize(cols, rows)
            elif msg_type == "signal":
                sig = msg.get("signal", "SIGINT")
                session.send_signal(sig)
            elif msg_type == "ping":
                await websocket.send_text(json.dumps({"type": "pong"}))
    except (WebSocketDisconnect, asyncio.CancelledError):
        pass
    finally:
        send_task.cancel()
        session.unsubscribe(out_queue)
