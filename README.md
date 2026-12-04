# solomail

A local, read-only index of your Gmail boxes, for you and your coding agents. One Rust binary,
one SQLite file: search answers in milliseconds, offline, with no API quota spent, and an MCP
server gives Claude Code (or any MCP client) the same search as a tool.

solomail only reads. It never sends, labels, archives or deletes. Every result carries the Gmail
message id, so the tool you already use for writes (for example
[gws](https://github.com/googleworkspace/cli) `batchModify`) can act on it.

```
$ solomail search "invoice from:stripe newer_than:60d" -n 1
2026-11-18 23:09  work 1a1f047acb5186fc  1a1f047acb5186fc
    Your receipt from Acme, Inc. #2007-3061-5176
    from Acme <invoice+statements@acme.example>  [UNREAD IMPORTANT Billing]
    …Powered by stripe [Invoice]-AM5WP9ZZ-0020.pdf Receipt-2007-3061-5176.pdf
```

## Numbers, measured on one Mac (Apple M5), December 2026

| | |
|---|---|
| First import, 8,060 messages | 447 s (18 messages/s, 8 workers) |
| Index size for those 8,060 | 83 MB |
| Search | 23 ms |
| Incremental sync, nothing new | under 2 s |
| Largest box imported | 400k messages, about 6 h, resumable |

The import speed is Gmail's quota, not the disk: `messages.get` with the full body is the
whole cost. A Google Cloud project created in 2026 got a "Total Query Cost" limit of 6,000 per
minute per user, about 3 full messages a second; an older project ran at 18.

## Install

macOS (tokens live in the Keychain):

```bash
curl -fL -o ~/.solo/bin/solomail --create-dirs \
  https://github.com/fortunto2/solomail/releases/latest/download/solomail-macos-arm64
chmod +x ~/.solo/bin/solomail
# or: cargo install --git https://github.com/fortunto2/solomail
```

As a Claude Code plugin (a skill plus the MCP server; the binary must be on PATH):

```
/plugin marketplace add fortunto2/solomail
/plugin install solomail@solomail
```

Or only the MCP server: `claude mcp add -s user solomail -- solomail mcp`.

## Set up

solomail needs an OAuth client for an installed app (a `client_secret.json` from Google Cloud,
Gmail API enabled). If you use gws, it reuses gws's client from `~/.config/gws-<name>/`.

```toml
# ~/.solo/mail/accounts.toml, one table per mailbox
[accounts.work]
gws = "~/.config/gws-work"     # the dir whose client_secret.json is the OAuth client
email = "me@example.com"       # optional: the login must be this address
query = "newer_than:3y"        # optional: what the first import lists
rate = 2.5                     # optional: gets per second at most
```

```bash
solomail login --account work          # browser consent, gmail.readonly only
solomail login --account all --from-gws   # or take the token gws already holds
solomail sync                          # first time: everything; later: what changed
```

`--from-gws` reads gws's refresh token with `gws auth export --unmasked` and pipes it straight
into the Keychain; nothing is printed. gws usually holds a wide grant (Drive, Calendar,
`gmail.modify`). Every access token solomail makes from it is narrowed at refresh to
`gmail.readonly`, or to `gmail.modify` alone when the grant has no `gmail.readonly` (Google
narrows only to scopes granted verbatim), and a token that comes back wider is refused. solomail
itself only issues GETs. For a token that is read-only at Google's end, use the browser login.

## Use

```bash
solomail search "contract label:clients after:2026-01-01"
solomail search "is:unread newer_than:1d"          # operators alone list the newest
solomail thread 1a1f047acb5186fc                    # thread or message id; bodies
solomail people acme.com                            # who wrote, who you wrote to
solomail status
```

Every command takes `--json`. Search operators: `from:` `to:` `cc:` `label:` (system id or
your label's name) `in:` `is:` `has:attachment` `after:` `before:` `newer_than:` `older_than:`
`account:` `thread:`. Words are BM25 over English and Russian stems; every word is required
first, any word if that finds nothing.

MCP (`solomail mcp`, stdio only): `mail_search` (query, account, thread_id, n_results) and
`mail_people` (filter, account, n_results).

## How it works

- **Full import.** Read the mailbox's `historyId` first, then list every message id, queue
  what the index lacks in a table, fetch the queue with N workers, one transaction per 200.
  Cut off half-way, the next run resumes from the queue.
- **Incremental.** `history.list` from the stored `historyId`: adds, deletes and label changes.
  The cursor moves only once the queue is empty, and every step is idempotent, so a run cut
  short replays safely.
- **Expired history.** Gmail keeps history about a week. A 404 there means resync: list again,
  drop what is gone, fetch what is new, refresh labels of the rest with a cheap
  `format=minimal` get.
- **What is stored.** Headers, labels, addresses (the contact graph behind `people`), and the
  plain-text body: HTML turned to text, quoted `>` lines dropped, capped at 64 KB, secrets
  (API keys, tokens, passwords) redacted. Spam and trash are left out.
- **Rate.** Fetches back off on 429, 5xx and 403 rate-limit answers; `rate` paces them so a
  small per-user quota keeps room for the other tools that share it.

Tests run sync against a fake Gmail API (full import, label changes, deletes, expired history,
resume after a cut), and search, parsing and the MCP server on their own.

## Credits

- The history-cursor handling follows a reading of [mxr](https://github.com/planetaryescape/mxr)
  (MIT/Apache-2.0): keep the largest `historyId` any page reports, and treat a 404 on history as
  an expired cursor. No code was copied.
- Query building, ё folding and secret redaction come from
  [solograph](https://github.com/fortunto2/solograph), which also offers `mail_search` from this
  crate inside its own MCP server.

MIT.
