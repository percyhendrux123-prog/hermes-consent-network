"""The consent door: other owners' messages are opened by a different OS user than the agent.

A check inside Hermes only sees Hermes's own tool calls. A script the agent writes can call the messaging
client itself, or read a file the client saved, and no hook sees that. The door removes what the script
needs. The client, its login, the policies, the receipts and the waiting asks belong to the door's user.
The agent's user gets one socket with one request, {"read": "<source>"}, and gets back decided messages.
It can't pass a command, a path or an argument, and it can't answer an ask.

The owner answers as the door's user, never through the agent:

  sudo -u door consent-door answer /var/lib/consent/door.json yes K7Q2XM

or from a phone: `replies` is a command of the owner's that prints new "consent yes CODE" lines from a
channel only the door can read (its own bot, not the agent's chat). It must print only messages sent by the
owner's own account: anyone else whose lines it prints could try codes. The door runs it before each read.
`fetch` should return unread messages only, or old ones will take up the time a read has.

  {"socket": "/run/consent/door.sock", "state_dir": "/var/lib/consent",
   "notify": ["/usr/local/bin/tell-owner"],          question on stdin
   "replies": ["/usr/local/bin/owner-replies"],      optional
   "sources": {"mail": {"fetch": ["/usr/local/bin/mailtool", "read", "--json"],
                        "items": "messages", "sender": "from.id", "text": "body", "own_ids": ["me"]}}}

Start it from a small root-owned launcher with `python3 -I` (see demo/door_two_users.sh). Without -I, Python
also loads code from the folder it is started in. What makes the door hold is the operating system: a
separate user, a client and login the agent's user can't read, and no way for it to become root or that user.
"""
from __future__ import annotations

import json
import os
import pwd
import secrets
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List

from . import ConsentNetwork, core, inbox

MAX_LINE = 4096
MAX_FETCH = 4 * 1024 * 1024
TALK = 5.0  # seconds for one caller to send its whole request, and again to take the reply


def _run(argv: Any, text: str = "", timeout: float = 15.0, errors: str = "strict") -> str:
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv) or not argv[0].startswith("/"):
        raise inbox.Unreadable("a command must be a list that starts with an absolute path")
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": pwd.getpwuid(os.geteuid()).pw_dir}
    proc = subprocess.run(argv, input=text.encode("utf-8", "replace"), capture_output=True, timeout=timeout, check=False,
                          env=env, cwd="/")
    if proc.returncode != 0 or len(proc.stdout) > MAX_FETCH:
        raise inbox.Unreadable("a command of the door failed")
    return proc.stdout.decode("utf-8", errors)


def _recv_line(conn: socket.socket) -> bytes:
    """One line within TALK seconds in all, however slowly it is sent."""
    stop, line = time.monotonic() + TALK, b""
    while b"\n" not in line:
        left = stop - time.monotonic()
        if left <= 0 or len(line) > MAX_LINE:
            raise OSError("no complete request")
        conn.settimeout(left)
        part = conn.recv(1024)
        if not part:
            raise OSError("closed")
        line += part
    return line


class Door:
    def __init__(self, config: Dict[str, Any], *, clock: Callable[[], float] = time.time):
        self.config = config
        settings = {"state_dir": config["state_dir"]}
        self.consent = ConsentNetwork(lambda k, d=None: settings.get(k, d), profile="door",
                                      notifier=self._tell_owner, clock=clock)
        self.consent.code_salt = lambda: secrets.token_hex(16)
        self.consent.how_to_answer = lambda code: (
            "Answer at the door only, never in your agent's chat: consent yes %s  or  consent no %s" % (code, code))

    def _tell_owner(self, _target: str, text: str) -> bool:
        _run(self.config.get("notify"), text, timeout=10.0)
        return True

    def take_replies(self) -> List[str]:
        if not self.config.get("replies"):
            return []
        try:
            lines = _run(self.config["replies"], timeout=10.0, errors="replace").splitlines()
        except (inbox.Unreadable, OSError, ValueError, subprocess.SubprocessError):
            return []  # no answers yet; every ask stays waiting
        done: List[str] = []
        for line in lines:
            m = core.ANSWER_RE.match(line) if len(line) <= 200 else None
            if m and len(done) < 100:
                done.append(self.consent.answer(m.group("code"), m.group("answer").lower() in ("yes", "approve"), via="door"))
        return done

    def read(self, source: Any) -> Dict[str, Any]:
        rule = self.config.get("sources", {}).get(source) if isinstance(source, str) else None
        if not isinstance(rule, dict):
            return {"error": "no such source"}
        self.take_replies()
        try:
            return json.loads(inbox.screen(dict(rule, source=source), "door", _run(rule.get("fetch")),
                                           lambda peer, text: self.consent.inbound(peer, text, outside=True),
                                           self.consent.knows(), self.consent.unreadable_message))
        except inbox.Unreadable as exc:
            return {"error": "withheld: %s" % exc}

    def handle(self, line: bytes) -> Dict[str, Any]:
        try:
            ask = json.loads(line)
            if isinstance(ask, dict) and set(ask) == {"read"}:
                return self.read(ask["read"])
        except Exception as exc:  # the text never leaves on an error; the caller gets the kind only
            return {"error": "withheld: %s" % type(exc).__name__}
        return {"error": "unknown request"}

    def _claim_socket(self) -> None:
        path = Path(self.config["socket"])
        folder = os.lstat(path.parent)
        if not stat.S_ISDIR(folder.st_mode) or folder.st_uid not in (0, os.geteuid()) or folder.st_mode & 0o022:
            raise SystemExit("door: %s must belong to root or the door's user, and nobody else may write to it" % path.parent)
        try:
            if stat.S_ISSOCK(os.lstat(path).st_mode):
                os.unlink(path)
        except FileNotFoundError:
            pass

    def serve(self, ready: Callable[[], None] = lambda: None) -> None:
        self._claim_socket()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            old = os.umask(0o117)  # owner and group only: put the agent's user in the socket's group
            try:
                server.bind(self.config["socket"])
            finally:
                os.umask(old)
            server.listen(8)
            ready()
            while True:
                conn, _ = server.accept()
                with conn:
                    try:
                        reply = self.handle(_recv_line(conn))
                        conn.settimeout(TALK)  # sendall treats this as one limit for the whole reply
                        conn.sendall(json.dumps(reply, ensure_ascii=False).encode("utf-8", "replace") + b"\n")
                    except OSError:
                        continue


def ask_door(path: str, source: str, timeout: float = 90.0) -> Dict[str, Any]:
    """The agent side."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(timeout)
        conn.connect(path)
        conn.sendall(json.dumps({"read": source}).encode() + b"\n")
        with conn.makefile("rb") as f:
            return json.loads(f.readline())


def main(argv: List[str]) -> int:
    if len(argv) == 3 and argv[0] == "read":
        print(json.dumps(ask_door(argv[1], argv[2]), indent=1, ensure_ascii=False))
        return 0
    if (len(argv) == 2 and argv[0] == "serve") or (len(argv) == 4 and argv[0] == "answer" and argv[2] in ("yes", "no")):
        if not sys.flags.isolated:
            print("door: start me with python3 -I, or code in the current folder could run as the door", file=sys.stderr)
            return 2
        os.umask(0o077)
        door = Door(json.loads(Path(argv[1]).read_text(encoding="utf-8")))
        if argv[0] == "serve":
            door.serve()
        print(door.consent.answer(argv[3], argv[2] == "yes", via="door"))
        return 0
    print("Usage: serve <door.json> | answer <door.json> yes|no <code> | read <socket> <source>", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
