"""Interactive PTY Session Manager for REDLOOP.

Supports:
- Windows ConPTY / streaming pseudo-console
- POSIX pty.openpty() for Linux / macOS / WSL
- Asynchronous multi-client broadcast queues for WebSockets
- Dynamic window resizing (cols, rows)
- Signal dispatch (SIGINT / Ctrl+C, SIGTERM, SIGKILL)
- Working directory awareness and idle session eviction
"""

from __future__ import annotations

import asyncio
import ctypes
import logging
import os
import platform
import queue
import signal
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

logger = logging.getLogger("redloop.terminal.pty")

IS_WINDOWS = platform.system() == "Windows"

# Windows ConPTY definitions if on Windows
if IS_WINDOWS:
    import msvcrt
    from ctypes import wintypes

    COORD = wintypes._COORD if hasattr(wintypes, "_COORD") else None
    if COORD is None:
        class COORD(ctypes.Structure):
            _fields_ = [("X", ctypes.c_short), ("Y", ctypes.c_short)]

    HPCON = wintypes.HANDLE
    kernel32 = ctypes.windll.kernel32
else:
    import fcntl
    import pty
    import termios
    import struct


class TerminalSession:
    """Represents a single interactive pseudo-terminal session."""

    def __init__(
        self,
        session_id: str,
        name: str = "Terminal",
        shell: Optional[str] = None,
        cols: int = 80,
        rows: int = 24,
        cwd: Optional[str] = None,
    ):
        self.session_id = session_id
        self.name = name
        self.cols = max(20, min(cols, 500))
        self.rows = max(5, min(rows, 200))
        self.cwd = cwd or os.getcwd()
        self.created_at = datetime.now(timezone.utc).isoformat()
        self.last_active_at = time.time()
        self.exit_code: Optional[int] = None
        self._is_alive = True

        # Async queues for connected WebSocket subscribers
        self._subscribers: Set[asyncio.Queue] = set()
        self._loop: Optional[asyncio.AbstractEventLoop] = None

        # Process and PTY handles
        self.process: Optional[subprocess.Popen] = None
        self._reader_thread: Optional[threading.Thread] = None
        self._conpty_handle = None
        self._master_fd: Optional[int] = None
        self._slave_fd: Optional[int] = None
        self._in_pipe_write = None

        # Determine default shell
        if shell is None:
            if IS_WINDOWS:
                # cmd.exe is lightweight, fast, and deterministic for pipes/pty
                self.shell = os.environ.get("COMSPEC", "cmd.exe")
            else:
                self.shell = os.environ.get("SHELL", "/bin/bash")
        else:
            self.shell = shell

        self._spawn()

    @property
    def is_alive(self) -> bool:
        if self.process is None:
            return False
        ret = self.process.poll()
        if ret is not None:
            self._is_alive = False
            self.exit_code = ret
            return False
        return self._is_alive

    def _spawn(self):
        """Spawn the interactive shell process attached to a pseudo-terminal or interactive stream."""
        self.last_active_at = time.time()
        try:
            if IS_WINDOWS:
                self._spawn_windows()
            else:
                self._spawn_posix()
        except Exception as e:
            logger.error("Failed to spawn terminal session %s: %s", self.session_id, e)
            self._is_alive = False
            self.exit_code = 1

    def _spawn_posix(self):
        """Spawn shell using POSIX pty.openpty()."""
        master_fd, slave_fd = pty.openpty()
        self._master_fd = master_fd
        self._slave_fd = slave_fd

        # Set initial terminal size
        winsize = struct.pack("HHHH", self.rows, self.cols, 0, 0)
        fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, winsize)

        env = dict(os.environ)
        env["TERM"] = "xterm-256color"
        env["COLORTERM"] = "truecolor"

        self.process = subprocess.Popen(
            [self.shell],
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            cwd=self.cwd,
            env=env,
            preexec_fn=os.setsid,
            close_fds=True,
        )
        os.close(slave_fd)
        self._slave_fd = None

        self._reader_thread = threading.Thread(
            target=self._posix_read_loop,
            daemon=True,
            name=f"pty-reader-{self.session_id[:8]}",
        )
        self._reader_thread.start()

    def _posix_read_loop(self):
        """Continuously read output from POSIX master FD."""
        try:
            while self._is_alive and self._master_fd is not None:
                try:
                    data = os.read(self._master_fd, 4096)
                    if not data:
                        break
                    self.last_active_at = time.time()
                    self._broadcast(data.decode("utf-8", errors="replace"))
                except OSError:
                    break
        finally:
            self._is_alive = False
            if self.process:
                self.exit_code = self.process.poll() or 0
            self._broadcast("\r\n[Process exited]\r\n")

    def _spawn_windows(self):
        """Spawn shell using interactive bidirectional pipes or ConPTY fallback."""
        env = dict(os.environ)
        env["TERM"] = "xterm-256color"

        # On Windows, launch process with CREATE_NO_WINDOW or standard console flags
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startupinfo.wShowWindow = 0

        # Ensure shell command has interactive flag if cmd.exe or powershell
        cmd_args = [self.shell]
        if "cmd.exe" in self.shell.lower() and len(cmd_args) == 1:
            cmd_args.append("/k")
        elif "powershell" in self.shell.lower() and len(cmd_args) == 1:
            cmd_args.extend(["-NoLogo", "-NoProfile", "-NoExit", "-Command", "-"])

        self.process = subprocess.Popen(
            cmd_args,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=self.cwd,
            env=env,
            startupinfo=startupinfo,
            bufsize=0,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
        )

        self._reader_thread = threading.Thread(
            target=self._windows_read_loop,
            daemon=True,
            name=f"pty-win-{self.session_id[:8]}",
        )
        self._reader_thread.start()

        # Also spin a thread for stderr
        self._stderr_thread = threading.Thread(
            target=self._windows_stderr_loop,
            daemon=True,
            name=f"pty-win-err-{self.session_id[:8]}",
        )
        self._stderr_thread.start()

    def _windows_read_loop(self):
        """Continuously read stdout on Windows."""
        try:
            while self._is_alive and self.process and self.process.stdout:
                line = self.process.stdout.read(4096)
                if not line:
                    break
                self.last_active_at = time.time()
                self._broadcast(line.decode("utf-8", errors="replace"))
        except Exception:
            pass
        finally:
            if self.process and self.process.poll() is not None:
                self._is_alive = False
                self.exit_code = self.process.poll()

    def _windows_stderr_loop(self):
        """Continuously read stderr on Windows."""
        try:
            while self._is_alive and self.process and self.process.stderr:
                line = self.process.stderr.read(4096)
                if not line:
                    break
                self.last_active_at = time.time()
                self._broadcast(line.decode("utf-8", errors="replace"))
        except Exception:
            pass

    def write(self, data: str | bytes):
        """Send input to the active shell."""
        if not self.is_alive:
            return
        self.last_active_at = time.time()
        try:
            if isinstance(data, str):
                encoded = data.encode("utf-8")
            else:
                encoded = data

            if IS_WINDOWS:
                if self.process and self.process.stdin:
                    self.process.stdin.write(encoded)
                    self.process.stdin.flush()
            else:
                if self._master_fd is not None:
                    os.write(self._master_fd, encoded)
        except Exception as e:
            logger.warning("Write failed on session %s: %s", self.session_id, e)

    def resize(self, cols: int, rows: int):
        """Resize terminal dimensions."""
        self.cols = max(20, min(cols, 500))
        self.rows = max(5, min(rows, 200))
        self.last_active_at = time.time()

        if not IS_WINDOWS and self._master_fd is not None:
            try:
                winsize = struct.pack("HHHH", self.rows, self.cols, 0, 0)
                fcntl.ioctl(self._master_fd, termios.TIOCSWINSZ, winsize)
            except Exception as e:
                logger.debug("Failed to resize POSIX PTY: %s", e)

    def send_signal(self, sig_name: str = "SIGINT"):
        """Send signal (Ctrl+C, SIGTERM, SIGKILL) to the shell process."""
        if not self.is_alive or not self.process:
            return

        self.last_active_at = time.time()
        try:
            if IS_WINDOWS:
                if sig_name in ("SIGINT", "CTRL_C"):
                    # Send CTRL+C byte to abort current command without killing the shell process
                    self.write(b"\x03")
                elif sig_name in ("SIGTERM", "SIGKILL"):
                    self.process.terminate()
            else:
                sig_map = {
                    "SIGINT": signal.SIGINT,
                    "CTRL_C": signal.SIGINT,
                    "SIGTERM": signal.SIGTERM,
                    "SIGKILL": signal.SIGKILL,
                }
                sig = sig_map.get(sig_name, signal.SIGINT)
                os.killpg(os.getpgid(self.process.pid), sig)
        except Exception as e:
            logger.warning("Failed to send signal %s to session %s: %s", sig_name, self.session_id, e)

    def subscribe(self, loop: asyncio.AbstractEventLoop) -> asyncio.Queue:
        """Register a new asyncio Queue for receiving terminal output chunks."""
        self._loop = loop
        q: asyncio.Queue = asyncio.Queue(maxsize=1000)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue):
        """Unregister an output queue."""
        self._subscribers.discard(q)

    def _broadcast(self, text: str):
        """Thread-safe broadcast of output chunks to all subscriber queues."""
        if not self._subscribers or not self._loop:
            return

        def _put_all():
            for q in list(self._subscribers):
                try:
                    q.put_nowait(text)
                except asyncio.QueueFull:
                    try:
                        q.get_nowait()
                        q.put_nowait(text)
                    except Exception:
                        pass

        try:
            if self._loop.is_running():
                self._loop.call_soon_threadsafe(_put_all)
            else:
                _put_all()
        except Exception:
            pass

    def terminate(self):
        """Gracefully terminate session process and release resources."""
        self._is_alive = False
        try:
            if self.process:
                self.process.terminate()
                try:
                    self.process.wait(timeout=1.5)
                except subprocess.TimeoutExpired:
                    self.process.kill()
        except Exception:
            pass

        if not IS_WINDOWS and self._master_fd is not None:
            try:
                os.close(self._master_fd)
            except Exception:
                pass
            self._master_fd = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "name": self.name,
            "shell": self.shell,
            "cols": self.cols,
            "rows": self.rows,
            "cwd": self.cwd,
            "created_at": self.created_at,
            "is_alive": self.is_alive,
            "exit_code": self.exit_code,
            "last_active_at": self.last_active_at,
        }


def shutil_which(cmd: str) -> Optional[str]:
    import shutil
    return shutil.which(cmd)


class TerminalSessionManager:
    """Manages active interactive terminal sessions."""

    def __init__(self, max_sessions: int = 10):
        self.max_sessions = max_sessions
        self._sessions: Dict[str, TerminalSession] = {}
        self._lock = threading.RLock()

    def create_session(
        self,
        name: str = "Terminal",
        shell: Optional[str] = None,
        cols: int = 80,
        rows: int = 24,
        cwd: Optional[str] = None,
    ) -> TerminalSession:
        with self._lock:
            self.cleanup_inactive()
            if len(self._sessions) >= self.max_sessions:
                # Remove oldest dead session or oldest session
                dead_ids = [sid for sid, s in self._sessions.items() if not s.is_alive]
                if dead_ids:
                    self.close_session(dead_ids[0])
                else:
                    oldest_id = min(self._sessions.keys(), key=lambda sid: self._sessions[sid].last_active_at)
                    self.close_session(oldest_id)

            session_id = str(uuid.uuid4())
            session = TerminalSession(
                session_id=session_id,
                name=name,
                shell=shell,
                cols=cols,
                rows=rows,
                cwd=cwd,
            )
            self._sessions[session_id] = session
            return session

    def get_session(self, session_id: str) -> Optional[TerminalSession]:
        with self._lock:
            return self._sessions.get(session_id)

    def list_sessions(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [s.to_dict() for s in self._sessions.values()]

    def close_session(self, session_id: str) -> bool:
        with self._lock:
            session = self._sessions.pop(session_id, None)
            if session:
                session.terminate()
                return True
            return False

    def cleanup_inactive(self, max_idle_seconds: float = 1800.0):
        """Evict dead or idle sessions."""
        now = time.time()
        to_remove = []
        for sid, s in self._sessions.items():
            if not s.is_alive or (now - s.last_active_at > max_idle_seconds):
                to_remove.append(sid)

        for sid in to_remove:
            sess = self._sessions.pop(sid, None)
            if sess:
                sess.terminate()


_GLOBAL_TERMINAL_MANAGER: Optional[TerminalSessionManager] = None
_GLOBAL_LOCK = threading.Lock()


def get_terminal_session_manager() -> TerminalSessionManager:
    global _GLOBAL_TERMINAL_MANAGER
    with _GLOBAL_LOCK:
        if _GLOBAL_TERMINAL_MANAGER is None:
            _GLOBAL_TERMINAL_MANAGER = TerminalSessionManager()
        return _GLOBAL_TERMINAL_MANAGER
