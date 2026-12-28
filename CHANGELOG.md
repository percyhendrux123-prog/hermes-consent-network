# Changelog

## 0.1.2

- Outbound asks that can't be checked are blocked. They used to be sent.
- The `consent-ask` line must be the first line, once, and the ask must be in one message field.
- An inbound message with two `consent-ask` lines goes to the owner.
- The `a2a_history` tool is blocked by default, because the transcript includes withheld asks.
- A policy file with a line the plugin can't read closes that peer. A bad `deny` entry used to be skipped.
- `max_pending: 0` means no questions. It used to mean 3. Policy file names match exactly on every disk.
- A stuck lock ends in a denial after 5 seconds. A full disk or a killed write no longer stops later receipts.
- The signature check refuses a malformed agent URL. It used to raise.

## 0.1.1

- Crafted text no longer makes parsing slow. An ask over 32,000 characters is denied unread.

## 0.1.0

- First version.
