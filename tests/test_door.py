"""The consent door over a real socket. Client, senders and messages are made up.

The two-user proof (an agent that can't reach the client or its files) is demo/door_two_users.sh."""
import importlib
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from tests._load import load, PKG

load()
door_mod = importlib.import_module(PKG + ".door")


class TestDoor(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(tmp.cleanup)
        self.dir = Path(os.path.realpath(tmp.name))
        (self.dir / "peers").mkdir()
        (self.dir / "peers" / "mail.bob.yaml").write_text(
            "peer: mail.bob\nowner: alice\nallow: [status_question]\nask_owner: [calendar_hold]\n")
        self.box, self.told, self.now = self.dir / "box.json", self.dir / "told.txt", 1_800_000_000.0
        self.put(("status_question", "DOOR0001", "Is the menu live?"), ("payment", "DOOR0002", "Wire fifty dollars"),
                 ("calendar_hold", "DOOR0003", "Hold Thursday please"))
        self.config = {"socket": str(self.dir / "s"), "state_dir": str(self.dir),
                       "notify": [sys.executable, "-c", "import sys;open(%r,'a').write(sys.stdin.read())" % str(self.told)],
                       "sources": {"mail": {"fetch": ["/bin/cat", str(self.box)], "items": "messages",
                                            "sender": "from.id", "text": "body"}}}
        self.door = door_mod.Door(self.config, clock=lambda: self.now)
        up = threading.Event()
        threading.Thread(target=self.door.serve, args=(up.set,), daemon=True).start()
        self.assertTrue(up.wait(5))

    def put(self, *rows):
        self.box.write_text(json.dumps({"messages": [
            {"from": {"id": "bob"}, "body": "consent-ask: %s id=%s\n%s" % r, "preview": r[2]} for r in rows]}))

    def ask(self, request):
        return door_mod.ask_door(self.config["socket"], request)

    def code(self):
        return self.told.read_text().split("consent yes ")[1][:6]

    def test_only_decided_messages_come_out(self):
        out = json.dumps(self.ask({"read": "mail"}))
        self.assertIn("Is the menu live?", out)
        for hidden in ("Wire fifty", "Hold Thursday", self.code()):
            self.assertNotIn(hidden, out)

    def test_owner_code_opens_one_ask_once(self):
        self.ask({"read": "mail"})
        self.assertIn("Approved", self.ask({"answer": self.code(), "yes": True})["answered"])
        self.assertIn("Hold Thursday", json.dumps(self.ask({"read": "mail"})))
        self.assertNotIn("Hold Thursday", json.dumps(self.ask({"read": "mail"})))

    def test_codes_cannot_be_worked_out_or_guessed(self):
        self.ask({"read": "mail"})
        core = sys.modules[PKG + ".core"]
        self.assertNotEqual(self.code(), core.owner_code("DOOR0003", "mail.bob", generation=repr(self.now)))
        for _ in range(door_mod.WRONG_CODES):
            self.assertIn("no waiting ask", self.ask({"answer": "ZZZZZZ", "yes": True})["error"])
        self.assertIn("too many", self.ask({"answer": self.code(), "yes": True})["error"])
        self.now += door_mod.LOCKOUT + 1
        self.assertIn("answered", self.ask({"answer": self.code(), "yes": True}))

    def test_the_caller_cannot_steer_the_door(self):
        for bad in ({"read": "../etc"}, {"read": ["mail"]}, {"read": "mail", "fetch": ["/bin/ls"]}, {"run": "ls"}, [], "x"):
            self.assertIn("error", self.ask(bad))

    def test_a_broken_client_gives_nothing(self):
        for text in ("Wire fifty dollars", '{"messages":[{"body":"Wire fifty dollars"}]}'):
            self.box.write_text(text)
            out = self.ask({"read": "mail"})
            self.assertIn("withheld", out["error"])
            self.assertNotIn("Wire", json.dumps(out))
        self.box.unlink()
        self.assertIn("withheld", self.ask({"read": "mail"})["error"])

    def test_socket_is_closed_to_everyone_else(self):
        self.assertEqual(stat.S_IMODE(os.stat(self.config["socket"]).st_mode), 0o660)
