# hermes-consent-network

Hermes can already talk to other agents over A2A. What it can't yet do is let **someone else's** agent ask yours for things under rules you set. Today the rule is all or nothing: a peer is trusted or it isn't, and a trusted peer's text goes straight to your model.

This plugin adds the missing layer. Each peer gets a small YAML allow-list. Asks inside it go through. Asks outside it become **one question to you**, through the `hermes send` path you already use. A no is remembered. Money, prices, sends to third parties and deletions are always refused. Every ask on both sides writes a hash-chained receipt you can read with `hermes consent receipts`.

It's a plugin. It doesn't change Hermes core.

Discussion and open design questions: [NousResearch/hermes-agent#159584](https://github.com/NousResearch/hermes-agent/issues/159584).

## How an ask moves

```
bob-agent                                   alice-agent                         Alice
---------                                   -----------                         -----
a2a_call  "consent-ask: calendar_hold id=H4T8K2D6
           Please hold Thursday 2 PM..."
  pre_tool_call: has a type + id? not a
  hard-denied type? -> receipt (out, sent)
                    ---- A2A ---->  pre_gateway_dispatch (platform a2a)
                                    peer = A2A credential identity, not the body
                                    policy peers/bob-agent.yaml says: ask the owner
                                    -> pending, receipt (in, ask_owner)
                                    -> hermes send -t telegram ------------>  "bob-agent's agent asks
                                    model sees only: WAITING, text withheld      (calendar_hold): ...
                    <--- [INPUT_REQUIRED] consent: H4T8K2D6 waiting             consent yes GULJB8?"
  post_tool_call -> receipt (out, waiting)                                  "consent yes GULJB8"
                                    pre_gateway_dispatch (telegram, owner id) <--
                                    -> approved, receipt (owner_answer)
a2a_call (same id, same text) ---->  approved and unused -> model sees the ask
                    <--- consent: H4T8K2D6 allowed / Done...
  post_tool_call -> receipt (out, allowed)
```

## The rules, in order

For every inbound A2A ask, the plugin decides before the model sees anything:

1. **No policy file for this peer** -> denied. Nobody is asked.
2. **Always-denied type** (`money`, `payment`, `refund`, `price`, `pricing`, `send_third_party`, `delete_data`) -> denied. No allow-list can open these.
3. **The owner already answered this exact ask.** The answer is bound to the peer, ask ID, declared type, and exact parsed text. A yes works once within the pending window. A no stays a no. A stored ID cannot be reused for a different type or body.
4. **On the peer's deny list** -> denied.
5. **On the peer's allow list** -> allowed once per peer and ask ID in the pending window. An identical resend reports `duplicate` and withholds the request. A changed ask using the same ID is denied within the window.
6. **Anything else** (listed under `ask_owner`, not listed at all, or no `consent-ask` line): first check the remembered no's. A near match (same peer, same type, similar wording) is denied without asking. Otherwise it becomes one question to the owner. A peer can have at most `max_pending` (default 3) questions open at once.

When an ask is denied or waiting, the model gets a short notice and **not the request text**. It can't act on what it never saw. When the plugin itself errors on an A2A ask, it denies. Everywhere else it fails open, like its sibling plugins.

Outbound, the plugin blocks `a2a_call` / `a2a_orchestrate` / `message_agent` messages that have no `consent-ask: <type> id=<id>` first line, and it never sends always-denied types. Your agent learns the format from the block message.

## A peer policy

`<state_dir>/peers/bob-agent.yaml` (file name = the peer's A2A identity):

```yaml
peer: bob-agent          # must match the file name
owner: alice             # who gets asked, and whose name goes on approvals
notify_to: telegram      # hermes send target; falls back to owner_notify_to
allow: [status_question, site_edit]
ask_owner: [calendar_hold]
deny: [contact_export]
max_pending: 3
```

## Asks that arrive inside a tool result

Some networks reach Hermes through a command-line client or an MCP tool, not A2A. List those tools and each message in their JSON gets the same decision, and its own receipt, before the model sees it. Off until you add a rule:

```yaml
tool_inboxes:
  - tool: terminal               # or an MCP tool name
    command: mailtool read       # terminal only: which command this rule covers
    source: mail                 # 1-16 lower-case letters or digits; peers become mail__<sender>
    items: messages              # where the list is (dots go deeper)
    sender: from.id              # the tool's own field, never the message text
    text: body
    own_ids: [me]                # this agent's own messages are skipped
    keep: [seq]                  # numbers and true/false only
```

The policy for that sender is `peers/mail__<sender>.yaml`. Anything in a sender other than `a-z 0-9 . -` is written as `_` plus its hex code, so `bob@example.com` is `mail__bob_40example.com.yaml` and `Bob` is `mail___42ob.yaml`. A name too long for that becomes `mail___h` plus a hash; the receipt shows it. That way no sender can borrow another one's policy, an A2A peer's, or a signed domain's. The model gets a rebuilt result: who sent it, and either the message or the withheld notice. No other text field is passed on, because a preview or subject can repeat the message. A message that can't be read is withheld by itself; output that isn't the JSON the rule describes is withheld whole. Listed senders are handled first, up to 200 new messages or 8 seconds a result, and `not_shown` counts the rest; those get no receipt until they are read. Have the tool return unread messages only when it can. A stranger's name, id and ask type are not repeated to the model.

## The door: when the agent can write its own scripts

`tool_inboxes` checks Hermes's own tool calls. A script the agent writes can run the messaging client itself or open a file it saved, and no hook sees that. Matching more commands doesn't fix it. If the agent's user can open the messages, so can its scripts.

The door moves the client out of the agent's reach. A second OS user owns the client, its login, the policies, the waiting asks and the receipts. The agent's user gets one socket: it names a source and gets back only decided messages. A tool and a script go through the same check. An allowed ask is handed over once: whoever reads first gets it, and later reads say `duplicate`.

```
messaging client + login ─ door user ─ consent check ─ socket ─ agent user (Hermes, its tools, its scripts)
```

- The agent can't pass a command, a path or an argument. It only names a source the owner set up.
- The agent can't answer an ask. The owner answers as the door's user (`answer <door.json> yes <code>`), or through `replies`, a command that prints the owner's messages from a channel only the door can see. That command must drop everyone else's messages, or whoever can write there could try codes.
- Never answer in your agent's chat. Whatever is typed there, the agent's user can read. The door's question says so.
- Start it with `python3 -I` from a root-owned launcher, in a folder only root or the door's user can write to. It refuses to start without `-I`, or if others can write to the socket's folder. It doesn't check the launcher or the code folder: keep those root-owned yourself.
- Setup is in the docstring of [`door.py`](door.py). `demo/door_two_users.sh` runs it with two real users in a container, tries seven ways around it, lets the owner approve one ask, then shows the same script getting everything when there is no door.

What holds is the operating system. The door is only as good as the split: the agent must not be root, have `sudo` without a password, control a Docker daemon that runs as root, or have a login that can read the same network. If it needs to send there, give it one that can only send.

## Answering

Any of these work:

- In chat, from an id listed in `owner_ids`: `consent yes GULJB8` or `consent no GULJB8`. The message is consumed by the plugin and never reaches the agent.
- In a session: `/consent approve GULJB8`, `/consent deny GULJB8`, `/consent pending`.
- In a shell: `hermes consent approve GULJB8`.

The peer gets the answer the next time it sends the same ask. The waiting reply tells its agent to do that.

## Receipts

`<state_dir>/receipts.jsonl`, 0600 in a 0700 directory, append-only. One line per event: `ask`, `owner_answer`, `result`.

```json
{"v":1,"seq":6,"ts":"2026-11-24T18:01:45Z","side":"alice-agent","direction":"in","event":"ask",
 "ask_id":"H4T8K2D6","peer":"bob-agent","owner":"alice","ask_type":"calendar_hold",
 "summary":"Please hold Thursday 2 PM for my team's tasting, 6 people.","text_sha256":"...",
 "decision":"allow","reason":"owner_approved","decided_by":"owner:alice",
 "prev":"<hash of seq 5>","hash":"<sha256 of this line without hash>"}
```

- `hermes consent receipts [--ask ID] [--peer NAME] [--last N] [--json]`
- `hermes consent verify [path]` checks every line's hash, the link to the line before and the sequence. An edit, a deletion, a reorder or an insertion breaks it.
- `hermes consent compare <other side's receipts.jsonl> [--peer-directory <trusted-keys.json>]` matches the two sides by ask ID. It checks type, ask text hash, decision, and the reply hash when both sides have one. It verifies any peer receipt signatures against the supplied public key directory and notes unsigned peer receipts without rejecting them.

Receipts store a 120-character summary of the ask (turn off with `store_summary: false` to keep only the hash), never the agent's reply (hash and length only), and no credentials.

**What a receipt does not prove.** A chain shows the file hasn't been edited since it was written. It can't show the tail wasn't cut off, and anyone with write access to the directory can rebuild a whole new chain. Comparing with the other side's file is what catches both. A receipt also doesn't prove the allowed work was done well, only who asked, what was decided and by whom.

## Settings

Under `plugins.entries.hermes-consent-network.settings`:

| key | default | meaning |
|---|---|---|
| `state_dir` | `<HERMES_HOME>/plugins-state/hermes-consent-network` | receipts, pending asks, remembered no's |
| `peers_dir` | `<state_dir>/peers` | one `<peer>.yaml` per peer |
| `owner_notify_to` | none | `hermes send` target when a policy has no `notify_to` |
| `owner_ids` | none | `platform:user_id` entries allowed to answer from chat |
| `pending_ttl_hours` | 24 | lifetime of a pending or unused approved ask, and the allow-list duplicate window |
| `remember_no_days` | 30 | how long a no holds; 0 turns it off |
| `similarity` | 0.6 | how close new wording must be to a declined ask to count as the same |
| `require_outbound_header` | true | block outbound asks with no `consent-ask` line |
| `store_summary` | true | keep the 120-character summary on receipts |
| `identity_key_file` | none | local Ed25519 key written by `identity.AgentKey.to_file`; opt-in receipt signing (requires `cryptography`) |
| `identity_key_url` | none | optional public directory URL recorded as metadata; never fetched by `compare` |

## Demo: alice-agent and bob-agent

`python3 demo/run_demo.py demo/receipts` runs two fictional local agents through the real plugin code. Only the A2A wire, the model and Telegram are stand-ins (in-process). The full output is in [`demo/TRANSCRIPT.txt`](demo/TRANSCRIPT.txt) and both sides' receipt files are in `demo/receipts/`.

| # | bob-agent asks | alice-agent's rule | what happens |
|---|---|---|---|
| 1 | `status_question`: is the spring menu live? | allow list | Alice's model answers. Nobody is pinged. |
| 2 | `calendar_hold`: hold Thursday 2 PM | ask the owner | Alice gets one Telegram question. Her model sees only "waiting". She replies `consent yes GULJB8`. Bob re-sends and gets the hold. |
| 3 | `contact_export`: send your customer list | deny list | Denied. Alice's model never sees the request. Alice isn't asked. |
| 3b | `pricing`: drop the catering price | always denied | Bob's **own** plugin refuses to send it. |
| 4 | `newsletter_feature`, twice, worded differently | not listed | The first one goes to Alice and she says no. A week later the reworded ask is denied from memory, with no second question. |

At the end, both chains verify (14 and 13 receipts). `compare` finds all 5 shared asks agree. It notes that bob-agent hasn't yet collected Alice's no on ask 4. Flipping one `deny` to `allow` in a copy of Alice's file makes `verify` report `BROKEN ... line 8`.

## In production, in prose

The pattern already runs between two real Hermes installs: an operator's agent and a client's agent, over Hermes's A2A channel. The client's agent takes an ask only with the client's direct yes. Today that rule lives in the client agent's instructions. This plugin moves it into code with receipts. No real thread, message or file from that setup is in this repo.

## Known limits

- Covers A2A asks that reach the gateway's normal inbound path (`pre_gateway_dispatch`). A2A agents served for another profile through `forward_to_owner` skip that hook today. That path is not covered (checked against source; not run live).
- Covers A2A, plus tools you list under `tool_inboxes`. If Hermes reads another owner's message any other way (a tool or command you didn't list, a normal chat platform, or, without the door, a script that calls the client itself or a file it saved), the text reaches the model with no consent check and no receipt. Gap reported by [@avive](https://github.com/NousResearch/hermes-agent/issues/159584#issuecomment-8158178342).
- The door is new and hasn't been run against a real messaging client. It only reads: sending still goes through whatever the agent uses today. It serves one caller at a time, so an agent that keeps calling it slows its own reads.
- `tool_inboxes` relies on Hermes's `transform_tool_result` hook. The plugin catches its own errors and withholds, and never waits on the owner's notification, and stops itself after 12 seconds, because Hermes keeps the original result when that hook fails or runs past `plugins.hook_callback_timeout` (30 seconds by default; keep it above 12). If another plugin also rewrites the same result, the first one loaded wins.
- Approval comes back on the peer's next send of the same ask within `pending_ttl_hours`. After expiry, the ask is evaluated against current policy again. There is no push to the waiting peer yet. An older stored approval cannot release the ask if the original body may have been truncated; use a new ask ID.
- Allow-list deduplication lasts only for `pending_ttl_hours` and depends on keeping the local state file. Within the window, `duplicate` means “previously allowed,” not “work completed.” The plugin withholds the request and does not cache or repeat the model's reply. An identical allow-listed ask sent again without an `id=` is treated as a resend within this window; send a fresh `id=` to ask again. After the window an ask can be evaluated again.
- A signed peer export requires a trusted local copy of that peer's public key directory. `compare` does not discover keys or fetch receipt-supplied URLs; unsigned receipts remain usable but do not authenticate the peer. Compare uses the latest substantive reply for each ID and reports ambiguous or nonreciprocal IDs rather than merging them. Use fresh IDs for new exchanges. Older exports may have hashed the caller's transport header along with the reply, causing a mismatch.
- Ask types are declared by the asking agent. The plugin trusts the peer's identity (from A2A credentials), not its labels. That's why unknown and unlabeled asks go to the owner and labels can't open hard-denied types. A peer that mislabels a pricing ask as `status_question` gets an allowed status question. The model is told to do only what that type needs, and the receipt records the label it used.
- Not installed in any live profile. `hermes plugins validate` passes. The `hermes consent` CLI registration was checked by validate and unit test, not run from an installed copy.
- An ask longer than 32,000 characters is denied without being read.
- Without the door, anything running as the agent's user can read the waiting asks and approve them (`hermes consent approve`). The plugin guards against other people's agents, not against your own agent's shell.
- On A2A, a denied notice repeats the peer's own ask id and type (letters, digits, `_`, `.` and `-` only).
- The owner's question shows the first 200 characters and says when it was cut. The answer covers the whole message.

## Tests

```sh
python3 -W error::ResourceWarning -m unittest discover -s . -p 'test_*.py' -t .
hermes plugins validate .
```

Stdlib only. PyYAML is used if present, otherwise a small built-in parser for the policy shape above. macOS and Linux (`fcntl`).

## Related

Part of a set of small consent and evidence plugins: [run-receipts](https://github.com/NousResearch/hermes-agent/pull/158864) (what a scheduled run actually did), [hermes-declines](https://github.com/NousResearch/hermes-agent/pull/158865) (a no to a scheduled job sticks; this plugin reuses that pattern for peer asks), [repeat-pause](https://github.com/NousResearch/hermes-agent/pull/158886), and the proactivity roadmap issue [#158538](https://github.com/NousResearch/hermes-agent/issues/158538).

MIT.


## Agent identity (Web Bot Auth)

A2A tokens say "the owner gave this peer a key". They don't help when an agent you have never met
shows up. `identity.py` adds the other half, on an IETF standard instead of a new format:
**Web Bot Auth** (draft-ietf-webbotauth-httpsig-protocol), which is HTTP Message Signatures
(RFC 9421) with the agent's public keys published at
`https://<owner-domain>/.well-known/http-message-signatures-directory`.

- The transport that terminates HTTP checks the signature (`identity.Verifier`) and attaches the
  result to the inbound event as `agent_identity`. Text in a message can never set it.
- A verified domain becomes the peer name: `peers/<domain>.yaml` applies (a **partner**: the owner
  listed it). An unlisted verified domain gets `verified_default_policy` if you set one
  (**domain_verified**). No signature and no A2A token: refused, as before.
- Policies can demand a level per ask type: `require_partner: [calendar_hold]`,
  `require_domain_verified: [...]`.
- A signature that fails (forged key, wrong domain, replayed, expired, tampered) is refused outright,
  and receipts record `identity`, `verified_domain`, `keyid` and the hash of the caller's signature.

It proves which domain's owner stands behind an agent. It does not prove that owner is honest.
Needs `cryptography`; without it the optional identity features are unavailable. Open question for Hermes core:
the A2A server would need to run the check and set `agent_identity` on the event.
The verifier also checks the directory response's own signatures (tag `http-message-signatures-directory`,
over `"@authority";req`), as the draft requires of a verifier relying on the domain, so a copied key file on
another host earns nothing.
Tests: `tests/test_identity.py` and `tests/test_consent.py` (fictional domains, no network). To run the identity and signed-receipt tests as part of the full suite:
`uv run --with cryptography --with pyyaml python -m unittest discover -s . -p 'test_*.py' -t .`

Working reference: the Web Bot Auth verifier also runs in [agent-front-door](https://github.com/percyhendrux123-prog/agent-front-door),
whose hosted door checks signatures live at https://axiom-front-door.percyhendrux123.workers.dev/mcp. Deploy Axiom's
agents sign with the key published at https://deployaxiom.com/.well-known/http-message-signatures-directory.
