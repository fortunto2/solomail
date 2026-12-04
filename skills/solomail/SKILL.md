---
name: solomail
description: "Search the user's Gmail boxes offline in a local index (solomail): find a message, a thread, a date or an amount, who wrote what, the people one corresponds with. Use when the user says 'find the email', 'what did X write', 'when did they reply', 'посмотри в почте', 'найди письмо', or a task needs facts that live in mail. Read-only: to label, archive or reply, hand the message ids to a tool that writes (gws). Do NOT use to send or change mail."
allowed-tools: Bash, Read
argument-hint: "[words and Gmail operators, e.g. 'invoice from:acme newer_than:30d']"
---

# solomail: search mail locally first

`solomail` keeps a local SQLite FTS5 index of one or more Gmail boxes. A search answers in
milliseconds, offline, with no API quota spent. Search it first; go to the Gmail API (gws)
only to act on what you found, or when the index is behind.

## Search

```bash
solomail search "invoice from:acme newer_than:30d" --json   # MCP: mail_search
solomail search "label:clients is:unread" -n 20
solomail thread <thread-or-message-id>                       # the whole thread, bodies
solomail people acme.com                                     # MCP: mail_people
solomail status                                              # accounts, counts, last sync
```

- Words are stemmed (English and Russian); every word is required first, any word if that
  finds nothing. Quote a phrase or an address with commas: `from:"Doe, Jane"`.
- Operators: `from:` `to:` `cc:` `label:` (system id or your label's name) `in:` `is:unread`
  `is:starred` `has:attachment` `after:YYYY-MM-DD` `before:` `newer_than:7d` `older_than:1y`
  `account:<name>` `thread:<id>`. An unknown operator is searched as a word.
- Operators alone list the newest matching mail (`is:unread newer_than:1d`).
- Each hit carries `id` (Gmail message id), `thread_id`, account, date, from, to, subject,
  labels (user labels by name) and a snippet with the match in `[brackets]`.

## Acting on results

solomail never writes. Pass the ids to the tool that does, e.g. with gws:

```bash
gws gmail users messages batchModify --params '{"userId":"me"}' \
  --json '{"ids":["<id>","<id>"],"removeLabelIds":["INBOX"]}'
```

Ask the user before anything that changes a mailbox.

## Freshness

`solomail sync` brings the index up to date from Gmail's history (seconds). If `status` shows
an old `synced` time and the question is about today, sync first. The first sync of a large
box takes hours; it resumes where it stopped.

## Gotchas

- Spam and trash are not indexed.
- Quoted reply lines (`> ...`) are not indexed, so a phrase is found in the message that said it.
- Bodies are capped at 64 KB; secrets (API keys, tokens, passwords) are redacted before indexing.
- A Gmail project with a small per-user quota makes the first import slow; `rate = 2.5` in the
  account's table leaves room for other tools that share it.
