"""The consent door over a real socket. Client, senders and messages are made up.

The two-user proof (an agent that can't reach the client or its files) is demo/door_two_users.sh."""
import importlib
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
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
        (self.dir / "peers" / "mail__bob.yaml").write_text(
            "peer: mail__bob\nowner: alice\nallow: [status_question]\nask_owner: [calendar_hold]\n")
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
        return self.raw(json.dumps(request).encode() + b"\n")

    def raw(self, *parts, pause=0.0):
        with socket.socket(socket.AF_UNIX) as c:
            c.settimeout(10)
            c.connect(self.config["socket"])
            try:
                for part in parts:
                    c.sendall(part)
                    time.sleep(pause)
                line = c.makefile("rb").readline()
            except OSError:
                return None
            return json.loads(line) if line else None

    def code(self):
        return self.told.read_text().split("consent yes ")[1][:6]

    def test_only_decided_messages_come_out(self):
        out = json.dumps(self.ask({"read": "mail"}))
        self.assertIn("Is the menu live?", out)
        for hidden in ("Wire fifty", "Hold Thursday", self.code()):
            self.assertNotIn(hidden, out)

    def test_owner_yes_opens_one_ask_once(self):
        self.ask({"read": "mail"})
        self.assertIn("Approved", self.door.consent.answer(self.code(), True))
        self.assertIn("Hold Thursday", json.dumps(self.ask({"read": "mail"})))
        self.assertNotIn("Hold Thursday", json.dumps(self.ask({"read": "mail"})))

    def test_owner_replies_come_through_the_doors_own_channel(self):
        replies = self.dir / "replies.txt"
        replies.write_text("")
        self.config["replies"] = ["/bin/cat", str(replies)]
        self.ask({"read": "mail"})
        replies.write_text("hello\nconsent yes ZZZZZZ\nconsent yes %s\n" % self.code())
        self.assertIn("Hold Thursday", json.dumps(self.ask({"read": "mail"})))
        replies.unlink()  # a broken channel means no answers, not an open door
        self.assertNotIn("Wire fifty", json.dumps(self.ask({"read": "mail"})))

    def test_junk_in_the_reply_channel_does_not_lose_the_owners_answer(self):
        replies = self.dir / "replies.bin"
        replies.write_bytes(b"")
        self.config["replies"] = ["/bin/cat", str(replies)]
        self.ask({"read": "mail"})
        replies.write_bytes(b"\xff\xfe bad\n" + b"noise\n" * 500 + b"consent yes %s\n" % self.code().encode())
        self.assertIn("Hold Thursday", json.dumps(self.ask({"read": "mail"})))

    def test_the_agent_cannot_answer_or_lock_the_owner_out(self):
        self.ask({"read": "mail"})
        for _ in range(20):
            self.assertEqual(self.ask({"answer": self.code(), "yes": True}), {"error": "unknown request"})
        self.assertNotIn("Hold Thursday", json.dumps(self.ask({"read": "mail"})))
        self.assertIn("Approved", self.door.consent.answer(self.code(), True))

    def test_codes_cannot_be_worked_out_and_the_question_says_where_to_answer(self):
        self.ask({"read": "mail"})
        core = sys.modules[PKG + ".core"]
        self.assertNotEqual(self.code(), core.owner_code("DOOR0003", "mail__bob", generation=repr(self.now)))
        self.assertIn("never in your agent's chat", self.told.read_text())

    def test_a_slow_caller_is_cut_off(self):
        before, door_mod.TALK = door_mod.TALK, 0.4
        self.addCleanup(setattr, door_mod, "TALK", before)
        start = time.monotonic()
        threading.Thread(target=self.raw, args=[b"{"] * 40, kwargs={"pause": 0.1}, daemon=True).start()
        time.sleep(0.05)
        self.assertIn("consent_checked", self.ask({"read": "mail"}))
        self.assertLess(time.monotonic() - start, 2.0)

    def test_refuses_a_socket_folder_others_can_write_to(self):
        os.chmod(self.dir, 0o770)
        with self.assertRaises(SystemExit):
            self.door._claim_socket()

    def test_refuses_to_start_without_isolated_python(self):
        code = "import sys;sys.path.insert(0,%r);from tests._load import load;load();import importlib;" \
               "sys.exit(importlib.import_module(%r).main(['serve','x']))" % (str(Path(__file__).parents[1]), PKG + ".door")
        r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("python3 -I", r.stderr)

    def test_the_caller_cannot_steer_the_door(self):
        for bad in ({"read": "../etc"}, {"read": ["mail"]}, {"read": "mail", "fetch": ["/bin/ls"]}, {"run": "ls"}, [], "x"):
            self.assertIn("error", self.ask(bad))

    def test_a_broken_client_gives_nothing(self):
        for text in ("Wire fifty dollars", '{"messages":[{"body":"Wire fifty dollars"}]}'):
            self.box.write_text(text)
            out = self.ask({"read": "mail"})
            self.assertIn("withheld", json.dumps(out))
            self.assertNotIn("Wire", json.dumps(out))
        self.box.unlink()
        self.assertIn("withheld", self.ask({"read": "mail"})["error"])

    def test_socket_is_closed_to_everyone_else(self):
        self.assertEqual(stat.S_IMODE(os.stat(self.config["socket"]).st_mode), 0o660)
