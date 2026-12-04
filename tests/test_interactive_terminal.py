"""Tests for Real Interactive Terminal Subsystem (Stage 2).

Validates:
- Real interactive shell process spawn & lifecycle
- Bidirectional input/output streaming
- Terminal dimension resize (cols, rows)
- Signal dispatch (SIGINT, SIGTERM)
- Session manager isolation, listing, and termination
- REST endpoints and WebSocket protocol
"""

import asyncio
import json
import os
import sys
import time
import pytest
from starlette.testclient import TestClient

from redloop.terminal.pty_session import (
    TerminalSession,
    TerminalSessionManager,
    get_terminal_session_manager,
)
from redloop.terminal.router_terminal import terminal_router
from fastapi import FastAPI


@pytest.fixture
def clean_manager():
    mgr = TerminalSessionManager(max_sessions=5)
    yield mgr
    mgr.cleanup_inactive(max_idle_seconds=0)


def test_session_spawn_and_lifecycle(clean_manager):
    session = clean_manager.create_session(name="TestShell", cols=80, rows=24)
    try:
        assert session.session_id is not None
        assert session.is_alive is True
        assert session.cols == 80
        assert session.rows == 24
        assert os.path.exists(session.cwd)

        # Verify listing
        sessions = clean_manager.list_sessions()
        assert len(sessions) == 1
        assert sessions[0]["session_id"] == session.session_id
    finally:
        clean_manager.close_session(session.session_id)
        assert session.is_alive is False


def test_session_write_and_echo(clean_manager):
    session = clean_manager.create_session(name="EchoTest")
    try:
        loop = asyncio.new_event_loop()
        q = session.subscribe(loop)

        # Write simple echo command
        session.write("echo RL_TEST_PONG\r\n")

        # Drain output until found or timeout
        received = []
        start = time.time()
        while time.time() - start < 5.0:
            while not q.empty():
                received.append(q.get_nowait())
            combined = "".join(received)
            if "RL_TEST_PONG" in combined:
                break
            time.sleep(0.05)

        session.unsubscribe(q)
        loop.close()
        combined = "".join(received)
        assert "RL_TEST_PONG" in combined
    finally:
        clean_manager.close_session(session.session_id)


def test_session_resize(clean_manager):
    session = clean_manager.create_session(cols=100, rows=30)
    try:
        assert session.cols == 100
        assert session.rows == 30

        session.resize(cols=120, rows=40)
        assert session.cols == 120
        assert session.rows == 40
    finally:
        clean_manager.close_session(session.session_id)


def test_session_signal_ctrl_c(clean_manager):
    session = clean_manager.create_session(name="SignalTest")
    try:
        assert session.is_alive is True
        session.send_signal("SIGINT")
        time.sleep(0.1)
        # Send a subsequent command to ensure session is responsive
        session.write("echo STILL_ALIVE\r\n")
        time.sleep(0.1)
        assert session.is_alive is True
    finally:
        clean_manager.close_session(session.session_id)


def test_session_manager_limits_and_eviction(clean_manager):
    s1 = clean_manager.create_session(name="S1")
    s2 = clean_manager.create_session(name="S2")
    s3 = clean_manager.create_session(name="S3")
    s4 = clean_manager.create_session(name="S4")
    s5 = clean_manager.create_session(name="S5")
    assert len(clean_manager.list_sessions()) == 5

    # Creating a 6th session should evict or recycle
    s6 = clean_manager.create_session(name="S6")
    assert len(clean_manager.list_sessions()) <= 5

    clean_manager.cleanup_inactive(max_idle_seconds=0)


def test_terminal_rest_api():
    app = FastAPI()
    app.include_router(terminal_router)
    client = TestClient(app)

    # 1. Create session
    resp = client.post("/api/terminal/sessions", json={"name": "APIShell", "cols": 90, "rows": 30})
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "created"
    sid = data["session"]["session_id"]

    try:
        # 2. Get session
        get_resp = client.get(f"/api/terminal/sessions/{sid}")
        assert get_resp.status_code == 200
        assert get_resp.json()["session"]["session_id"] == sid

        # 3. List sessions
        list_resp = client.get("/api/terminal/sessions")
        assert list_resp.status_code == 200
        assert any(s["session_id"] == sid for s in list_resp.json()["sessions"])

        # 4. Resize
        resize_resp = client.post(f"/api/terminal/sessions/{sid}/resize", json={"cols": 110, "rows": 35})
        assert resize_resp.status_code == 200
        assert resize_resp.json()["cols"] == 110

        # 5. Signal
        sig_resp = client.post(f"/api/terminal/sessions/{sid}/signal", json={"signal": "SIGINT"})
        assert sig_resp.status_code == 200

        # 6. Write
        write_resp = client.post(f"/api/terminal/sessions/{sid}/write", json={"data": "test\n"})
        assert write_resp.status_code == 200

    finally:
        # 7. Close session
        del_resp = client.delete(f"/api/terminal/sessions/{sid}")
        assert del_resp.status_code == 200
        assert del_resp.json()["status"] == "closed"


def test_terminal_websocket_communication():
    app = FastAPI()
    app.include_router(terminal_router)
    client = TestClient(app)

    # Create session first
    resp = client.post("/api/terminal/sessions", json={"name": "WSShell"})
    sid = resp.json()["session"]["session_id"]

    try:
        with client.websocket_connect(f"/api/terminal/ws/{sid}") as ws:
            # Send ping
            ws.send_text(json.dumps({"type": "ping"}))
            data = ws.receive_text()
            msg = json.loads(data)
            assert msg.get("type") in ("pong", "stdout")

            # Send resize
            ws.send_text(json.dumps({"type": "resize", "cols": 100, "rows": 30}))
    finally:
        client.delete(f"/api/terminal/sessions/{sid}")
