"""The consent door: other owners' messages are opened by a different OS user than the agent.

A check inside Hermes only sees Hermes's own tool calls. A script the agent writes can call the messaging
client itself, or read a file the client saved, and no hook sees that. The door removes what the script
needs. The client, its login, the policies, the receipts and the waiting asks belong to the door's user.
The agent's user gets one socket with two verbs:

  {"read": "<source>"}                       -> the decided messages, the same for a person, a tool or a script
  {"answer": "<code>", "yes": true|false}    -> the owner's answer; the code is random and only the owner gets it

The agent can't pass arguments, a path or a command. It only names a source the owner configured.

Run as the door's user:  python3 -m hermes_consent_network.door serve <door.json>

  {"socket": "/run/consent/door.sock", "state_dir": "/var/lib/consent",
   "notify": ["/usr/local/bin/tell-owner"],                    question on stdin
   "sources": {"mail": {"fetch": ["/usr/local/bin/mailtool", "read", "--json"],
                        "items": "messages", "sender": "from.id", "text": "body", "own_ids": ["me"]}}}

What makes it hold is the operating system, not this file: a separate user, a client and login the agent's
user can't read, and no way for the agent to become root or the door's user.
"""
from __future__ import annotations

import json
import os
import secrets
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict

from . import ConsentNetwork, inbox

MAX_LINE = 4096
MAX_FETCH = 4 * 1024 * 1024
WRONG_CODES = 5       # wrong answers allowed per LOCKOUT seconds, over all callers
LOCKOUT = 600.0
CLEAN_ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}


def _run(argv: Any, text: str = "", timeout: float = 20.0) -> str:
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv) or not argv[0].startswith("/"):
        raise inbox.Unreadable("command must be a list that starts with an absolute path")
    env = dict(CLEAN_ENV, HOME=str(Path.home()))
    proc = subprocess.run(argv, input=text, text=True, capture_output=True, timeout=timeout, check=False, env=env)
    if proc.returncode != 0 or len(proc.stdout) > MAX_FETCH:
        raise inbox.Unreadable("the messaging client did not answer")
    return proc.stdout


class Door:
    def __init__(self, config: Dict[str, Any], *, clock: Callable[[], float] = time.time):
        self.config = config
        self._clock = clock
        self._wrong: list = []
        settings = {"state_dir": config["state_dir"]}
        self.consent = ConsentNetwork(lambda k, d=None: settings.get(k, d), profile="door",
                                      notifier=self._tell_owner, clock=clock)
        # Codes elsewhere are derived from the ask. Here the agent can reach `answer`, so they must be unguessable.
        self.consent.code_salt = lambda: secrets.token_hex(16)

    def _tell_owner(self, _target: str, text: str) -> bool:
        _run(self.config.get("notify"), text)
        return True

    def read(self, source: Any) -> Dict[str, Any]:
        rule = self.config.get("sources", {}).get(source) if isinstance(source, str) else None
        if not isinstance(rule, dict):
            return {"error": "no such source"}
        try:
            rule = dict(rule, source=source)
            return json.loads(inbox.screen(rule, "door", _run(rule.get("fetch")), self.consent.inbound))
        except inbox.Unreadable as exc:
            return {"error": "withheld: %s" % exc}

    def answer(self, code: Any, yes: Any) -> Dict[str, Any]:
        now = self._clock()
        self._wrong = [t for t in self._wrong if now - t < LOCKOUT]
        if len(self._wrong) >= WRONG_CODES:
            return {"error": "too many wrong codes; try again later"}
        if not isinstance(code, str) or not isinstance(yes, bool) or self.consent.pending().by_code(code) is None:
            self._wrong.append(now)
            return {"error": "no waiting ask has that code"}
        return {"answered": self.consent.answer(code, yes, via="door")}

    def handle(self, line: bytes) -> Dict[str, Any]:
        try:
            ask = json.loads(line)
            if isinstance(ask, dict) and set(ask) == {"read"}:
                return self.read(ask["read"])
            if isinstance(ask, dict) and set(ask) == {"answer", "yes"}:
                return self.answer(ask["answer"], ask["yes"])
        except Exception as exc:  # the text never leaves on an error; the caller gets the kind only
            return {"error": "withheld: %s" % type(exc).__name__}
        return {"error": "unknown request"}

    def serve(self, ready: Callable[[], None] = lambda: None) -> None:
        path = self.config["socket"]
        try:
            if stat.S_ISSOCK(os.lstat(path).st_mode):
                os.unlink(path)
        except FileNotFoundError:
            pass
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            old = os.umask(0o117)  # owner and group only: put the agent's user in the socket's group
            try:
                server.bind(path)
            finally:
                os.umask(old)
            server.listen(8)
            ready()
            while True:
                conn, _ = server.accept()
                with conn:
                    try:
                        conn.settimeout(5)
                        line = b""
                        while b"\n" not in line and len(line) <= MAX_LINE:
                            part = conn.recv(1024)
                            if not part:
                                break
                            line += part
                        reply = self.handle(line) if len(line) <= MAX_LINE else {"error": "request too long"}
                        conn.settimeout(30)
                        conn.sendall(json.dumps(reply, ensure_ascii=False).encode() + b"\n")
                    except OSError:
                        continue


def ask_door(path: str, request: Dict[str, Any], timeout: float = 60.0) -> Dict[str, Any]:
    """The agent side."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(timeout)
        conn.connect(path)
        conn.sendall(json.dumps(request).encode() + b"\n")
        with conn.makefile("rb") as f:
            return json.loads(f.readline())


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "serve":
        os.umask(0o077)
        Door(json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))).serve()
    elif len(sys.argv) == 4 and sys.argv[1] == "read":
        print(json.dumps(ask_door(sys.argv[2], {"read": sys.argv[3]}), indent=1, ensure_ascii=False))
    else:
        sys.exit("Usage: door serve <door.json> | door read <socket> <source>")
