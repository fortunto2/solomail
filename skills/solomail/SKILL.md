---
name: solomail
description: "Search the user's Gmail boxes offline in a local index (solomail): find a message, a thread, a date or an amount, who wrote what, the people one corresponds with. Use when the user says 'find the email', 'what did X write', 'when did they reply', 'посмотри в почте', 'найди письмо', or a task needs facts that live in mail. Also: what matters in the inbox now and what to clear ('разбери почту', 'что важного', 'отпишись'), who introduced whom, and whether a domain's SPF/DMARC/DKIM is sound. Draft Gmail messages and send with --yes only after human approval."
allowed-tools: Bash, Read
argument-hint: "[words and Gmail operators, e.g. 'invoice from:acme newer_than:30d']"
---

# solomail: search mail locally first

`solomail` keeps a local SQLite FTS5 index of one or more Gmail boxes. A search answers in
milliseconds, offline, with no API quota spent. Search it first; go to the Gmail API (gws)
only to act on what you found, or when the index is behind.

Before writing or drafting a reply, read the comments at the top of `~/.solo/mail/accounts.toml`:
the user may note there which box (and which alias or domain) sends what. Reply from the box the
thread lives in unless that note says otherwise.

**Sending** — List identities with `solomail identities --account A`. Draft first with
`solomail send --account A --from EMAIL --to EMAIL --subject S --body-file F` (add
`--reply-to-thread ID` for replies). Show the draft and From to the human. Only after they approve
both the exact text and the From identity, send that draft:
`solomail send --account A --draft DRAFT_ID --yes`. It goes as Gmail holds it, with their edits.

When installed, the approval window opens by default for `send`, `trash` and
`unsubscribe` with `--yes`. Drafts never ask. Read the exit code:

- 1: not sent. 2: `--from` is not an address of this box. The message says why.
- 3: nobody knows whether Gmail took the letter. Do not send again: look in Gmail's Sent.
- 4: the owner declined. Stop. 5: nobody answered the window. Ask the owner, do not repeat.

`--again` (the same letter once more) and `--handover` (a reply to somebody outside the thread)
override a refusal: use them only when the owner said so.

## Search

```bash
solomail search "invoice from:acme newer_than:30d" --json   # MCP: mail_search
solomail search "label:clients is:unread" -n 20
solomail thread <thread-or-message-id>                       # the whole thread, bodies
solomail people acme.com                                     # MCP: mail_people
solomail status                                              # accounts, counts, last sync
```

- Words are stemmed (English and Russian); every word is required first, any word if that
  finds nothing. A quoted phrase is searched as its words. Quote a value with spaces or commas:
  `from:"Doe, Jane"`.
- `from:` and `to:` take a whole address, a domain with its subdomains, the part before the @,
  whole words of a name, or `me`. Part of a word finds nobody.
- Operators: `from:` `to:` `cc:` `label:` (system id or your label's name) `in:` `is:unread`
  `is:starred` `has:attachment` `after:YYYY-MM-DD` `before:` `newer_than:7d` `older_than:1y`
  `account:<name>` `thread:<id>`. An unknown operator is searched as a word. A leading `-`
  negates a word or an operator: `newer_than:30d -from:noreply -in:inbox`.
- Operators alone list the newest matching mail (`is:unread newer_than:1d`).
- Each hit carries `id` (Gmail message id), `thread_id`, account, date, from, to, subject,
  labels (user labels by name) and a snippet with the match in `[brackets]`.

## Attachments

```bash
solomail attachment <message-id>                  # MCP: mail_attachment. List: index, name, mime, size
solomail attachment <message-id> --index 2        # save it, get a small preview
```

Always use this, not a connector that returns file bytes. The original lands in
`~/Library/Caches/solomail/attachments/<account>/<message-id>/` (a cache: swept 14 days after the fetch; `--out` to keep a file); an image comes back as one preview block
(at most 1200 px), a PDF as its text (about 4000 chars) plus page previews for scans. Read the
saved `path` only if the preview is not enough; `--full` (`full: true`) returns the original.

## The inbox and acting on mail

```bash
solomail --json                     # MCP: mail_inbox. What matters (last 3 days), then groups
solomail apply notifications --plan ID   # `plan` of that JSON; add --yes to do it
solomail archive "in:inbox from:shop.example"   # likewise, --yes to do it
solomail undo                       # the last run that archived or trashed; --yes to do it
solomail keep                       # hold each inbox to 10 conversations that need you (-n N);
                                    # --yes archives the rest and saves keep-last.json, whose
                                    # important_archived lists important mail past the cap
solomail unsubscribe [sender]       # candidates, or one sender's one-click unsubscribe
solomail --judge                    # first ask the decision model (sends mail text to it)
```

Show the user the list and get a yes before any `--yes`. `apply` without `--plan` is refused after
your view: the plan has to be the one the user saw. `open_alerts` are alarms with no recovery yet;
`awaiting_reply` and `important_older` are in no group, so report them too.

`archive` and `trash` read their query strictly: an unknown label or operator, or a name that only
partly matches, is an error, not a wider search. Fix the query; do not drop the condition. `more`
in the JSON means the limit (`-n`, 500) left mail out.

A non-zero exit after `--yes` names what was not done; the rest was. Codes 4 and 5 are as for `send`.
Trash is reversible for 30 days; a `mailto:` unsubscribe is printed, never sent. A 403 "insufficient" means the token is read-only:
the user runs `solomail login --account A --write`.

### Tuning what matters: `rules.toml`

`rules.toml` sits next to the accounts file: `~/.solo/mail/rules.toml` by default, or in the
directory of `SOLOMAIL_ACCOUNTS` when a profile sets it. `solomail rules` prints the path in
force. The score and tier come from weights and rules in this file, read on every call (no
rebuild, no restart). While triaging, write down what you learn about the owner's mail as a rule
instead of remembering it: a sender who matters, a domain that is noise, a subject that is
always urgent. Each rule names its reason in `why`; a matched rule shows in `why` of the inbox
and in `rules` of a search hit.

```toml
[weights]            # any score term (`solomail rules` lists them with values)
important = 2        # the score from which mail counts as important

[[rule]]
from = "*.gov.tr"    # address, domain, glob (* ?) or re:<regex>; case ignored
subject = "re:fatura|invoice"   # optional; account = "sd" also optional
score = 4
why = "tax office"

[[rule]]
from = "cold-sequences.example"
waits = false        # never waits for a reply; true makes even machine mail wait
tier = 5             # 1 colleague .. 5 machine mail
```

`waits = true` keeps a sender as a person: its mail counts as `awaiting_reply` even when it
looks like machine mail (a robot or notifier address, a Gmail category, a bulk sender), while
it is in the inbox and until the owner writes in that thread. With several matching rules, the
last one with `waits` decides.

Run `solomail rules` after an edit: a typo or bad regex is an error naming the file, never a
silent fall back to defaults (the inbox then fails until it is fixed).

## People and chains

```bash
solomail graph jane@acme.example    # MCP: mail_graph. Contacts both ways, first contact
solomail intro jane                 # who introduced them
solomail path bob@x.example         # MCP: mail_graph path_to. The chain from the user to Bob
```

## Mail authentication

`solomail auth [domain..] [--contacts N] --json`: SPF, DMARC and DKIM key sizes, with the fix
for each finding. Without a domain: the user's own domains (freemail skipped).

## Freshness

`solomail sync` brings the index up to date from Gmail's history (seconds). If `status` shows
an old `synced` time and the question is about today, sync first. The first sync of a large
box takes hours; it resumes where it stopped.

## Gotchas

- Spam and trash are not indexed.
- The quoted original of a reply is not indexed, so a phrase is found in the message that said it;
  `[>…]` marks where it was cut. A forward keeps its text.
- Bodies are capped at 64 KB; secrets (API keys, tokens, passwords) are redacted before indexing.
- Login codes and links show as `[redacted:login-code]` and the like. Do not look for a way around it:
  ask the owner.
- A Gmail project with a small per-user quota makes the first import slow; `rate = 2.5` in the
  account's table leaves room for other tools that share it.
