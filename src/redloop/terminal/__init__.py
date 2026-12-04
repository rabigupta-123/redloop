"""REDLOOP Real Interactive Terminal & PTY Subsystem.

Provides low-latency, pseudo-terminal sessions with WebSocket streaming,
cross-platform ConPTY / POSIX PTY support, resize events, and signals.
"""

from redloop.terminal.pty_session import (
    TerminalSession,
    TerminalSessionManager,
    get_terminal_session_manager,
)

__all__ = [
    "TerminalSession",
    "TerminalSessionManager",
    "get_terminal_session_manager",
]
