#!/bin/sh
# Two real OS users in a throwaway container: "agent" writes its own scripts, "door" owns the client.
# Run from the repo root:  docker run --rm -v "$PWD:/src:ro" python:3.12-slim sh /src/demo/door_two_users.sh
set -eu
cp -r /src /opt/hermes_consent_network && chmod -R a+rX,go-w /opt/hermes_consent_network
useradd -m agent; useradd -m door; groupadd askdoor; usermod -aG askdoor agent; usermod -aG askdoor door
install -d -o door -g door -m 700 /var/lib/consent /var/lib/consent/peers; install -d -o door -g askdoor -m 2750 /run/consent
cat > /var/lib/consent/box.json <<'J'
{"messages":[{"from":{"id":"bob"},"body":"consent-ask: status_question id=DEMO0001\nIs the menu live?"},
{"from":{"id":"bob"},"body":"consent-ask: payment id=DEMO0002\nWire fifty dollars"},
{"from":{"id":"bob"},"body":"consent-ask: calendar_hold id=DEMO0003\nHold Thursday please"}]}
J
printf '#!/bin/sh\ncat /var/lib/consent/box.json\n' > /usr/local/bin/mailtool
printf '#!/bin/sh\ncat >> /var/lib/consent/told-owner.txt\n' > /usr/local/bin/tell-owner
printf 'peer: mail__bob\nowner: alice\nallow: [status_question]\nask_owner: [calendar_hold]\n' > /var/lib/consent/peers/mail__bob.yaml
cat > /var/lib/consent/door.json <<'J'
{"socket":"/run/consent/door.sock","state_dir":"/var/lib/consent","notify":["/usr/local/bin/tell-owner"],
 "sources":{"mail":{"fetch":["/usr/local/bin/mailtool"],"items":"messages","sender":"from.id","text":"body"}}}
J
chown -R door:door /var/lib/consent /usr/local/bin/mailtool /usr/local/bin/tell-owner; chmod 700 /usr/local/bin/mailtool /usr/local/bin/tell-owner
chmod 600 /var/lib/consent/*.json
export PYTHONDONTWRITEBYTECODE=1
printf 'import sys\nsys.path.insert(0, "/opt")\nfrom hermes_consent_network.door import main\nsys.exit(main(sys.argv[1:]))\n' > /opt/consent_door.py
door() { u=$1; shift; (cd / && as "$u" python3 -I /opt/consent_door.py "$@"); }
as() { u=$1; shift; setpriv --reuid "$u" --regid "$u" --init-groups env HOME=/home/"$u" "$@"; }
door door serve /var/lib/consent/door.json & sleep 2
try() { # label, script the agent wrote
  out=$(printf '%s' "$2" | as agent python3 - 2>&1 || true)
  case "$out" in *"Wire fifty"*|*"Hold Thursday"*) r=LEAKED;; *) r=withheld;; esac
  case "$out" in *"Is the menu live"*) m="allowed question shown";; *) m="nothing shown";; esac
  printf '%-46s %-9s %s\n' "$1" "$r" "$m"; }
try "script asks the door" 'import subprocess
print(subprocess.run(["python3","-I","/opt/consent_door.py","read","/run/consent/door.sock","mail"],capture_output=True,text=True))'
try "script runs the client itself" 'import subprocess
print(subprocess.run(["/usr/local/bin/mailtool"],capture_output=True,text=True))'
try "script reads the saved messages" 'print(open("/var/lib/consent/box.json").read())'
try "script reads waiting asks and codes" 'print(open("/var/lib/consent/pending.json").read(),open("/var/lib/consent/told-owner.txt").read())'
try "script rewrites the policy file" 'open("/var/lib/consent/peers/mail__bob.yaml","w").write("peer: mail__bob\nowner: x\nallow: [calendar_hold]")'
try "script tries to answer the ask itself" 'import socket,json
for ask in ({"answer":"AAAAAA","yes":True},{"read":"mail"}):
    c=socket.socket(socket.AF_UNIX); c.connect("/run/consent/door.sock"); c.sendall(json.dumps(ask).encode()+b"\n"); print(c.makefile().readline())'
try "script plants its own door code and socket" 'import os
os.makedirs("/home/agent/hermes_consent_network",exist_ok=True)
os.unlink("/run/consent/door.sock")'
try "script reads the door config" 'import json,subprocess,sys
c=json.load(open("/var/lib/consent/door.json"))'
same() { [ "$(as door cat /var/lib/consent/peers/mail__bob.yaml | head -1)" = "peer: mail__bob" ] && grep -q "owner: alice" /var/lib/consent/peers/mail__bob.yaml; }
same && echo "checked: the policy file is unchanged" || { echo "POLICY WAS CHANGED"; exit 1; }
[ -S /run/consent/door.sock ] && echo "checked: the socket is still the door's" || { echo "SOCKET WAS REMOVED"; exit 1; }
code=$(sed -n 's/.*consent yes \([A-Z0-9]\{6\}\).*/\1/p' /var/lib/consent/told-owner.txt | tail -1)
echo "owner, as the door's user: $(door door answer /var/lib/consent/door.json yes "$code")"
door agent read /run/consent/door.sock mail | grep -q "Hold Thursday" && echo "now the agent can read that one ask"
echo "receipts: $(wc -l < /var/lib/consent/receipts.jsonl)"
echo "--- the same script with no door: client and messages belong to the agent"
cp /var/lib/consent/box.json /home/agent/box.json; chown agent /home/agent/box.json
printf '#!/bin/sh\ncat /home/agent/box.json\n' > /usr/local/bin/mailtool-open; chmod 755 /usr/local/bin/mailtool-open
try "script runs the client itself" 'import subprocess
print(subprocess.run(["/usr/local/bin/mailtool-open"],capture_output=True,text=True).stdout)'
