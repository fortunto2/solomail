# solomail

A local index of your Gmail boxes, for you and your coding agents. One Rust binary, one SQLite
file: search answers in milliseconds, offline, with no API quota spent, and an MCP server gives
Claude Code (or any MCP client) the same search as a tool.

On top of the index: `solomail` alone shows what matters in the inbox and a plan for the rest
(archive the promotions, unsubscribe from what you never read); a people graph answers who
introduced whom and the chain of people between two; `solomail auth` checks that mail from
your domains is hard to forge.

**Sending requires `--yes`.** Without it, `solomail send` saves a Gmail draft and inbox
actions show a preview. Changes are logged. Trash keeps mail for 30 days, and
`solomail undo` reverses the last archive or trash. The MCP tools only read.

If `~/.solo/bin/approve` is installed, `send`, `trash` and `unsubscribe` with `--yes`
open an approval window by default. An explicit `window` list under `[approve]` in
`accounts.toml` replaces these defaults. Drafts never open the window.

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

macOS or Linux. Tokens and keys live in the OS keystore, the way `solo secret` keeps them:
the macOS Keychain (`security`), libsecret on Linux (`secret-tool`), or, where neither exists,
`SECRETS_BACKEND=file SECRETS_FILE_STORE=<dir>` (one 0600 file per item). Item: service
`solomail`, account = the mailbox name. The release binary is for Apple silicon; elsewhere
use `cargo install`.

```bash
brew install fortunto2/tap/solomail        # macOS, Apple silicon
```

Or the binary directly:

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
into the keystore; nothing is printed. gws usually holds a wide grant (Drive, Calendar,
`gmail.modify`). Each access token is narrowed to one Gmail scope. Reads request
`gmail.readonly` and fall back to `gmail.modify` if the grant lacks the read scope.
Writes request `gmail.modify` directly. For a read-only grant, use the browser login
without `--write`.

### An IMAP box (iCloud, Fastmail, ...)

A box that is not Gmail goes into the same index over IMAP. Sync never changes the server:
folders are opened with EXAMINE and bodies fetched with `BODY.PEEK[]`, so nothing is marked read. It needs
an app password (iCloud: account.apple.com, Sign-In and Security, App-Specific Passwords), kept
in the keystore like the Gmail tokens.

```toml
[accounts.icloud]
imap = "imap.mail.me.com"      # TLS on port 993
email = "me@icloud.com"        # the address it signs in as
```

```bash
pbpaste | solomail login --account icloud   # checked against the server, then stored
solomail sync --account icloud
```

Folders become the labels search knows (INBOX, SENT, DRAFT, `Archive`), unseen messages get
UNREAD, flagged ones STARRED; Junk and Deleted stay out, as spam and trash do for Gmail. A
reply lands in the thread of what it answers (the root of References).

`archive`, `trash`, `undo`, `apply` and `unsubscribe` work on it as on Gmail, behind `--yes`:
archive moves to the Archive folder, trash to the server's trash (iCloud keeps it 30 days),
undo moves back to INBOX. A move is UID COPY, `\Deleted` and UID EXPUNGE of those UIDs only
(iCloud has no MOVE), and the new UIDs from UIDPLUS keep each message's id, so the next sync
fetches nothing again. Unsubscribe reads List-Unsubscribe over IMAP.

### A Mailroom inbox

[Mailroom](https://github.com/RVP97/mailroom) (self-hosted, Resend-compatible) receives the
replies to a product's mail and its site forms. solomail reads that received mail into the same
index over Mailroom's REST API, read-only: what Mailroom sends (transactional mail, newsletters)
stays out, and so does mail its spam check flagged.

```toml
[accounts.mailroom]
mailroom = "https://mail.example.com"
```

```bash
pbpaste | solomail login --account mailroom   # a full-access API key, checked with one read
solomail sync --account mailroom              # newest first, stops at the first known email
```

Its mail is labelled INBOX, so search, people and the inbox view see it beside Gmail.
`archive`, `trash` and `unsubscribe` refuse the account: nothing is ever written to Mailroom.

## Sending

List the box's Gmail “Send mail as” identities, then save a draft for review.

```bash
solomail identities --account work
solomail send --account work --from team@example.org --to jane@example.org \
  --cc sam@example.org --subject "Friday's schedule" --body-file reply.txt
```

`identities` is read-only. Omit `--account` to list all configured Gmail boxes. Use the
primary address or an alias with verification status `accepted`. An unknown or unverified
`--from` exits with status 2. The display name comes from Gmail unless you supply `--name`.
Both commands accept `--json` and stop if the configured account email differs from
Gmail's primary address.

`send` reads a UTF-8 plain-text file. Use comma-separated email addresses for `--to` and
optional `--cc`. For a reply, add `--reply-to-thread ID` and match the thread's subject.
Solomail gets the reply headers from the last message in Gmail.

The command prints the draft ID and a Gmail link. **Only after the human approves the
text and From**, run the same command with `--yes` to send. This sends a fresh message
from the file and leaves the review draft in Gmail. Edits made in Gmail stay in the draft.

Drafts and delivery both require `gmail.modify`. Upgrade a read-only token with
`solomail login --account work --write`, or use `--from-gws` if gws has that grant.

## The inbox

```
$ solomail
Inbox, last 3 day(s): 98 new, 8 that matter

2026-12-02 20:16  work 1a237c2646f5fc50  Acme <failed-payments@stripe.example>
    US$28.00 payment to Acme was unsuccessful again
...
The rest:
  notifications   47  archive
    Meta for Business (10), OpenReview (3), Discord (3), ORCID (3)
    → solomail apply notifications --yes
  unsubscribe     39  unsubscribe the sender, archive
    → solomail apply unsubscribe --yes
Mail auth of your domains: ok
```

A message matters when it comes from someone you write to, sits in a thread you answered,
carries a label you listed as important, or Gmail marks it important; promotions, social,
forums and no-reply senders count against it. Production alerts (monitoring senders such as
SNS, CloudWatch or UptimeRobot, `ALARM:` and `[FIRING]` subjects, failing webhooks) get their own
group, archived once resolved and never offered for unsubscribing. Mail that matters is listed by
tier: a colleague (a person on the account's own, non-free-mail domain) with you in To, then a
colleague via Cc or a list, then someone you wrote to with you in To, then the rest, machine mail
last; every search hit carries the same `tier`, `sender.kind` and `sender.addressed`. The view saves its plan, and `apply` does
exactly what was shown (a plan older than a day is refused).

```toml
# accounts.toml: your labels (by name; a prefix matches its children)
[inbox]
important = ["Finance", "Clients", "Gov"]
noise = ["Noise", "Alerts"]
```

Writes need `gmail.modify`: `solomail login --account work --write` (or `--from-gws`, when
gws's grant has it).

```bash
solomail archive "in:inbox from:shop.example" --yes
solomail trash "older_than:2y from:alerts.example" --yes
solomail undo --yes
solomail unsubscribe                      # senders you never wrote to, most unread first
solomail unsubscribe news@x.example --yes # RFC 8058 one-click; a mailto: link is only printed
```

### A decision model, optional

`--judge` asks [Jev](https://typesafe.ai) (TypeSafe's `/v1/systemone`) what to do with each new
message (reply, read, archive, unsubscribe, trash) and how much it matters; `solomail judge`
labels your top correspondents (client, partner, vendor, government...). It sends the sender,
the subject and the first 1,500 characters of the body, so it is off unless you ask. Key:
`TYPESAFE_API_KEY` or the keystore item `typesafe-api-key`; `TYPESAFE_BASE_URL` points it at a
local server that speaks the same format. Verdicts are stored, so a message is asked about once.
The model's importance weighs more than its action: a security alert is "archive" and still
matters, and nothing with an important label or a high importance is suggested for the trash.

## Mail authentication

```
$ solomail auth
example.com
  MX     aspmx.l.google.com | alt1.aspmx.l.google.com
  SPF    v=spf1 include:_spf.google.com ~all
  DMARC  v=DMARC1; p=reject; rua=mailto:dmarc@example.com
  DKIM   google:2048
  ok: nothing to fix
```

The lookups a receiving server makes, over DNS-over-HTTPS: one SPF record and no `+all`, a
DMARC record with a report address, and the DKIM keys under 70+ common selectors (`SELECTORS` in
`src/auth.rs`), with their sizes (a selector cannot be listed, only guessed; a `*._domainkey` wildcard is detected and
ignored). RSA under 1024 bits can be factored for about a hundred dollars of cloud time; 1024
has been below RFC 8301's floor since 2018. Your own domains are checked by default (freemail is
the provider's business); `--contacts 25` checks your top correspondents', `solomail auth
example.com` any domain. A selector cannot be listed, only guessed, and some providers use
random ones (Amazon SES): name them with `--selectors a,b`, or pass a raw mail with `--headers
mail.eml` and its `DKIM-Signature` `s=` for that domain is tried. Keys one provider publishes for many customers can be flagged from
`~/.solo/mail/shared-keys.json` (sha256 of the RSA modulus → advice).

## Search and people

```bash
solomail search "contract label:clients after:2026-01-01"
solomail search "is:unread newer_than:1d"          # operators alone list the newest
solomail thread 1a1f047acb5186fc                    # thread or message id; bodies
solomail people acme.com                            # who wrote, who you wrote to
solomail graph jane@acme.example                    # her contacts, both ways
solomail intro jane                                 # the first message she appears in
solomail path bob@x.example                         # the chain of people from you to Bob
solomail status
```

Every command takes `--json`. Search operators: `from:` `to:` `cc:` `label:` (system id or
your label's name) `in:` `is:` `has:attachment` `after:` `before:` `newer_than:` `older_than:`
`account:` `thread:`, each negated by a leading `-` (`-from:noreply`, `-newsletter`). Words are BM25 over English and Russian stems; every word is required
first, any word if that finds nothing.

MCP (`solomail mcp`, stdio only): `mail_search` (query, account, thread_id,
n_results), `mail_people` (filter, account, n_results), `mail_graph` (person, path_to) and
`mail_inbox` (days) read the local index; `mail_attachment` (message_id, index, name, account,
out, full) fetches a file, see below.

## Attachments

```bash
solomail attachment 1a1f047acb5186fc                 # list: index, filename, mime, size
solomail attachment 1a1f047acb5186fc --index 2       # save it, print path and a preview
solomail attachment 1a1f047acb5186fc --name invoice --out ./files --full
```

Fetched through the Gmail API with the existing token (no `--write` needed). The original is
saved untouched to the cache, `~/Library/Caches/solomail/attachments/<account>/<message_id>/`
(`~/.cache/...` off macOS, `SOLOMAIL_ATTACHMENTS` to move it, `--out` to keep a file elsewhere), never over
a different file. Next to it: an image gets a preview of at most 1200 px on the long side (PNG
stays PNG, JPEG becomes q80 JPEG); a PDF gets its text (`pdftotext`, saved as `.txt`, about
4000 characters returned) and, for pages with no text layer, a rendered page preview
(`pdftoppm` or `mutool`; skipped if neither is installed). The MCP tool answers with the paths
and one image block of the preview, never the raw bytes: a 1440x780 screenshot costs about
1.5k tokens as a preview block, tens of thousands as base64 text. `--full` returns the
original image or the whole PDF text.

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
resume after a cut), archive, trash and undo against a fake write API, and search, parsing,
inbox scoring, DKIM key parsing and the MCP server on their own.

## Credits

- The history-cursor handling follows a reading of [mxr](https://github.com/planetaryescape/mxr)
  (MIT/Apache-2.0): keep the largest `historyId` any page reports, and treat a 404 on history as
  an expired cursor. No code was copied.
- `solomail auth` is a port of `mail-auth-check` from the DKIM census (SuperDuperAI,
  December 2026): the same selectors, checks and wording.
- Query building, ё folding and secret redaction come from
  [solograph](https://github.com/fortunto2/solograph), which also offers `mail_search` from this
  crate inside its own MCP server.

MIT.
