//! Gmail send-as identities, plain-text drafts and explicitly confirmed delivery.
//!
//! A delivery is written to `actions.jsonl` before it leaves (`send-attempt`) and after
//! Gmail answers (`send`, or `send-failed` with what is known), so a send that was cut off
//! is seen by the next one: the same letter is not sent twice without `--again`.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use regex::Regex;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::act::GmailWrite;
use crate::approve::{Answer, Reply, note};
use crate::args::Args;
use crate::cli::{pretty, s};
use crate::google::{Google, MaybeSubmitted, pct};
use crate::parse::{Addr, addresses, header};

// A verified alias can belong to more than one mailbox. Check the token's
// primary identity before listing aliases or choosing a sender.
fn checked_aliases<'a>(
    list: &'a Value,
    acct: &crate::Account,
) -> Result<(&'a [Value], Option<&'a str>)> {
    let aliases = list["sendAs"]
        .as_array()
        .context("Gmail returned no sendAs list")?;
    let primary = aliases
        .iter()
        .find(|a| a["isPrimary"] == true)
        .and_then(|a| a["sendAsEmail"].as_str())
        .filter(|email| !email.is_empty());
    if let Some(expected) = &acct.email {
        let actual = primary.context("Gmail returned no primary sendAs address")?;
        ensure!(
            actual.eq_ignore_ascii_case(expected),
            "account {} expects {expected}, but Gmail is signed in as {actual}",
            acct.name
        );
    }
    Ok((aliases, primary))
}

pub(crate) fn identities(a: &Args) -> Result<()> {
    let mut rows = Vec::new();
    for acct in crate::pick(a.val("account"))? {
        if a.val("account").is_none() && (acct.imap.is_some() || acct.mailroom.is_some()) {
            continue;
        }
        let list = Google::connect(&acct)?.send_as()?;
        let (aliases, _) = checked_aliases(&list, &acct)?;
        for alias in aliases {
            rows.push(json!({
                "account": acct.name, "email": s(alias, "sendAsEmail"),
                "display_name": s(alias, "displayName"), "default": alias["isDefault"] == true,
                "primary": alias["isPrimary"] == true, "verification_status": s(alias, "verificationStatus")
            }));
        }
    }
    if a.on("json") {
        println!("{}", pretty(&Value::Array(rows)));
    } else {
        println!("account\temail\tdisplay name\tdefault\tverification");
        for r in rows {
            println!(
                "{}\t{}\t{}\t{}\t{}",
                s(&r, "account"),
                s(&r, "email"),
                s(&r, "display_name"),
                if r["default"] == true { "yes" } else { "no" },
                s(&r, "verification_status")
            );
        }
    }
    Ok(())
}

/// The CLI distinguishes a rejected sender (exit 2) from an API failure.
#[derive(Debug)]
pub struct InvalidFrom;

impl std::error::Error for InvalidFrom {}

impl fmt::Display for InvalidFrom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "--from must be a primary or verified address listed by `solomail identities`"
        )
    }
}

fn sender<'a>(aliases: &'a [Value], from: &str) -> Result<&'a Value> {
    let alias = aliases
        .iter()
        .find(|a| s(a, "sendAsEmail").eq_ignore_ascii_case(from))
        .ok_or(InvalidFrom)?;
    if alias["isPrimary"] != true
        && !s(alias, "verificationStatus").eq_ignore_ascii_case("accepted")
    {
        return Err(InvalidFrom.into());
    }
    Ok(alias)
}

/// How a send ended short of a delivery: what decides whether to try again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stopped {
    NotSent,
    Unknown,
    Declined,
    NoAnswer,
}

impl Stopped {
    /// The exit code. 2 is `InvalidFrom`.
    fn code(self) -> i32 {
        match self {
            Stopped::NotSent => 1,
            Stopped::Unknown => 3,
            Stopped::Declined => 4,
            Stopped::NoAnswer => 5,
        }
    }
}

impl fmt::Display for Stopped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Stopped::NotSent => "Nothing was sent",
            Stopped::Unknown => "It may have gone through. Check Gmail before trying again",
            Stopped::Declined => "Delivery was declined. Nothing was sent",
            Stopped::NoAnswer => "Delivery was not approved. Nothing was sent",
        })
    }
}

pub(crate) fn send(a: &Args) -> Result<()> {
    let Err(e) = run(a) else { return Ok(()) };
    match e.downcast_ref::<Stopped>() {
        Some(stopped) if !e.is::<InvalidFrom>() => {
            note(&format!("Error: {e:#}"));
            std::process::exit(stopped.code())
        }
        _ => Err(e),
    }
}

fn run(a: &Args) -> Result<()> {
    let account = a.val("account").context("send needs --account")?;
    // Fail on bad input before any keychain or network work.
    let source = source(a)?;
    let mut accts = crate::pick(Some(account))?;
    ensure!(accts.len() == 1, "send needs one account, not a group");
    let acct = accts.remove(0);
    let api = Google::connect_write(&acct).context(Stopped::NotSent)?;
    let yes = a.on("yes");
    let desk = Desk {
        acct: &acct,
        api: &api,
        log: crate::act::log_path(),
        confirm: &|title, preview| crate::approve::decide("send", title, preview),
        again: a.on("again"),
        handover: a.on("handover"),
    };
    let done = desk.handle(&source, yes)?;
    let action = if yes { "send" } else { "draft" };
    let url = gmail_url(&done.mailbox, &done.response, yes);
    let output = if a.on("json") {
        pretty(
            &json!({"action":action, "account":acct.name, "mailbox":done.mailbox,
            "from":done.from, "id":done.id(), "url":url}),
        )
    } else {
        format!(
            "{} {}\n{url}",
            if yes { "sent" } else { "draft" },
            done.id()
        )
    };
    report_success(io::stdout().lock(), &output);
    if yes && let Err(e) = queue_sent(&crate::db_path(), &acct.name, done.id()) {
        note(&format!("Sent, but not queued for the local index: {e:#}"));
    }
    Ok(())
}

/// The next sync fetches the sent letter, so a search before the full history finds it.
fn queue_sent(db: &Path, account: &str, id: &str) -> Result<()> {
    if !db.exists() {
        return Ok(());
    }
    let store = crate::store::Store::open(db)?;
    crate::store::queue(&store.db, account, id, false)
}

/// Where the letter comes from: the command line and a file, or a draft in Gmail.
enum Source<'a> {
    File {
        from: &'a str,
        name: Option<&'a str>,
        to: &'a str,
        cc: Option<&'a str>,
        subject: &'a str,
        body: String,
        thread: Option<&'a str>,
    },
    Draft(&'a str),
}

fn source(a: &Args) -> Result<Source<'_>> {
    let gmail_id = |id: &str| {
        !id.is_empty()
            && id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    };
    if let Some(id) = a.val("draft") {
        ensure!(gmail_id(id), "invalid draft id");
        ensure!(
            a.on("yes"),
            "send --draft needs --yes: it is a draft already"
        );
        let mut own = "from name to cc subject body-file reply-to-thread".split(' ');
        if let Some(extra) = own.find(|k| a.val(k).is_some()) {
            bail!("--{extra} does not go with --draft: the draft is sent as it is in Gmail");
        }
        return Ok(Source::Draft(id));
    }
    let required = |key: &str| a.val(key).with_context(|| format!("send needs --{key}"));
    let from = address(required("from")?).context(InvalidFrom)?;
    let to = required("to")?;
    let subject = required("subject")?;
    let file = required("body-file")?;
    let body = std::fs::read_to_string(file).with_context(|| format!("reading {file} as UTF-8"))?;
    recipients(to)?;
    let cc = a.val("cc");
    cc.map(recipients).transpose()?;
    words(subject)?;
    let thread = a.val("reply-to-thread");
    ensure!(thread.is_none_or(gmail_id), "invalid thread id");
    let name = a.val("name");
    Ok(Source::File {
        from,
        name,
        to,
        cc,
        subject,
        body,
        thread,
    })
}

/// The most time the reads before a submission may take together.
const READING: Duration = Duration::from_secs(if cfg!(test) { 5 } else { 30 });
/// The most time the submission itself may take.
const SUBMITTING: Duration = Duration::from_secs(60);
/// How long a letter that went out blocks an identical one.
const REPEAT_DAYS: i64 = 7;

/// One account ready to send.
struct Desk<'a> {
    acct: &'a crate::Account,
    api: &'a Google,
    log: PathBuf,
    confirm: &'a dyn Fn(&str, &str) -> Result<Reply>,
    /// Send even a letter that went out before, or may have.
    again: bool,
    /// Reply in a thread to somebody who took no part in it.
    handover: bool,
}

/// What Gmail took: its answer, the mailbox's primary address and the sender.
#[derive(Debug)]
struct Done {
    response: Value,
    mailbox: String,
    from: String,
}

impl Done {
    fn id(&self) -> &str {
        s(&self.response, "id")
    }
}

/// A letter as Gmail gets it, and as the owner reads it.
struct Ready {
    /// The Gmail message to submit; of a draft, the text Gmail held when it was read.
    message: Value,
    letter: Letter,
    /// The id of the message a draft held then: an edit gives it another one.
    held: Option<String>,
}

impl Desk<'_> {
    fn handle(&self, source: &Source, yes: bool) -> Result<Done> {
        let not_sent = |e: anyhow::Error| match e.is::<InvalidFrom>() {
            true => e,
            false => e.context(Stopped::NotSent),
        };
        self.api.finish_within(READING);
        note(&format!(
            "Reading account {} from Gmail, up to {} s, nothing sent yet",
            self.acct.name,
            READING.as_secs()
        ));
        let (ready, mailbox) = self.prepare(source, yes).map_err(not_sent)?;
        let from = ready.letter.from.email.clone();
        let response = if yes {
            self.deliver(source, &ready, &mailbox)?
        } else {
            self.save_draft(ready.message)?
        };
        Ok(Done {
            response,
            mailbox,
            from,
        })
    }

    /// Everything Gmail has to say before the letter is final, and the mailbox's address.
    fn prepare(&self, source: &Source, yes: bool) -> Result<(Ready, String)> {
        let list = self.api.send_as()?;
        let (aliases, primary) = checked_aliases(&list, self.acct)?;
        if yes && self.acct.email.is_none() {
            let (name, is) = (&self.acct.name, primary.unwrap_or("an unknown address"));
            bail!(
                "account {name} has no `email` in {}, so nothing says this is the right mailbox. \
                 Gmail is signed in as {is}: if that is the one, add email = \"{is}\" to [accounts.{name}]",
                crate::config_path().display()
            );
        }
        let (message, letter, held) = match source {
            Source::File {
                from,
                name,
                to,
                cc,
                subject,
                body,
                thread,
            } => {
                let alias = sender(aliases, from)?;
                let thread = thread.map(|id| self.api.thread_headers(id)).transpose()?;
                if let Some(thread) = &thread {
                    ensure!(
                        same_subject(thread, subject),
                        "--subject must match the thread's subject (Gmail will not thread it otherwise)"
                    );
                }
                let mail = Mail {
                    from: s(alias, "sendAsEmail"),
                    name: name.unwrap_or_else(|| s(alias, "displayName")),
                    to,
                    cc: *cc,
                    subject,
                    body,
                };
                let mut letter = mail.letter();
                if let Some(thread) = &thread {
                    letter.reply = self.reply(thread, aliases, &letter)?;
                }
                (mail.request(thread.as_ref())?, letter, None)
            }
            Source::Draft(id) => {
                let draft = self.api.draft(id)?;
                let mut letter = Letter::parse(&draft["message"])?;
                sender(aliases, &letter.from.email)?;
                if let Some(id) = draft["message"]["threadId"].as_str() {
                    letter.reply = self.reply(&self.api.thread_headers(id)?, aliases, &letter)?;
                }
                let mut message = json!({"raw": draft["message"]["raw"]});
                if letter.reply.is_some() {
                    message["threadId"] = draft["message"]["threadId"].clone();
                }
                let held = draft["message"]["id"].as_str().map(str::to_string);
                (message, letter, held)
            }
        };
        let ready = Ready {
            message,
            letter,
            held,
        };
        Ok((ready, primary.unwrap_or_default().to_string()))
    }

    /// Who is answered and when they wrote, None in a thread with nothing but drafts. Refused
    /// when nobody in To took part in the thread: the letter would reach the wrong person
    /// under a conversation that is not theirs.
    fn reply(&self, thread: &Value, aliases: &[Value], letter: &Letter) -> Result<Option<String>> {
        let real: Vec<&Value> = real_messages(thread).collect();
        let Some(last) = real.last() else {
            return Ok(None);
        };
        let all: Vec<String> = real
            .iter()
            .flat_map(|m| ["From", "Reply-To", "To", "Cc"].map(|h| addresses(header(m, h))))
            .flatten()
            .map(|a| a.email)
            .collect();
        let own = |email: &String| {
            aliases
                .iter()
                .any(|a| s(a, "sendAsEmail").eq_ignore_ascii_case(email))
        };
        let mut others: BTreeSet<&str> = all.iter().filter(|e| !own(e)).map(|e| &**e).collect();
        if others.is_empty() {
            others = all.iter().map(|e| &**e).collect(); // a note to oneself
        }
        ensure!(
            self.handover || letter.to.iter().any(|a| others.contains(&*a.email)),
            "nobody in --to took part in this thread (its people: {}). Use --handover to answer somebody else in it",
            others.into_iter().collect::<Vec<_>>().join(", ")
        );
        Ok(Some(format!(
            "{}, {}",
            header(last, "From"),
            header(last, "Date")
        )))
    }

    fn save_draft(&self, message: Value) -> Result<Value> {
        self.api.finish_within(SUBMITTING);
        let response = self.api.submit(message, false).map_err(|e| {
            let stopped = stopped(&e);
            e.context(stopped)
        })?;
        self.record(json!({"action":"draft", "ids":[s(&response, "id")]}));
        Ok(response)
    }

    /// Approval, then one submission between two log entries.
    fn deliver(&self, source: &Source, ready: &Ready, mailbox: &str) -> Result<Value> {
        let (letter, name) = (&ready.letter, &self.acct.name);
        let hash = letter.hash(name);
        self.check_repeat(&hash).context(Stopped::NotSent)?;
        let title = format!("Send this email to {}?", letter.whom());
        let preview = letter.preview(&format!("{name} ({mailbox})"));
        let reply = (self.confirm)(&title, &preview).context(Stopped::NotSent)?;
        if let Some(why) = reply.refusal() {
            return Err(anyhow!(why).context(match reply.answer {
                Answer::Refused => Stopped::Declined,
                _ => Stopped::NoAnswer,
            }));
        }
        // From the last look at the log to the answer in it, one send at a time.
        let _turn = crate::approve::turn(
            &self.log.with_file_name(format!("send-{name}.lock")),
            &format!("Waiting for another send from {name}, nothing sent yet"),
        )
        .context(Stopped::NotSent)?;
        let id = self
            .last_look(source, ready, &hash)
            .context(Stopped::NotSent)?;
        note(&format!("Submitting the letter to {}", letter.whom()));
        self.api.finish_within(SUBMITTING);
        // The approved bytes, a draft's too: by its id alone Gmail sends what it holds by then.
        // AI-TODO: `submit_draft` with {"id", "message"} would take the place of the trash below.
        let _ = Google::submit_draft;
        match self.api.submit(ready.message.clone(), true) {
            Ok(response) => {
                self.record(json!({"action":"send", "ids":[s(&response, "id")],
                    "attempt":id, "hash":hash}));
                // Left in Drafts, it could be sent again. An edited one is not this message.
                if matches!(&ready.held, Some(id) if !self.api.trash(id).unwrap_or(false)) {
                    note("The draft is still in Gmail's Drafts: delete it there");
                }
                Ok(response)
            }
            Err(e) => {
                let stopped = stopped(&e);
                let outcome = if stopped == Stopped::Unknown {
                    "unknown"
                } else {
                    "not sent"
                };
                self.record(json!({"action":"send-failed", "outcome":outcome,
                    "attempt":id, "hash":hash}));
                Err(e
                    .context(format!("to {}, \"{}\"", letter.whom(), letter.subject))
                    .context(stopped))
            }
        }
    }

    /// The checks the approval wait has made stale, and the log entry without which nothing
    /// is submitted. Returns the attempt's id.
    fn last_look(&self, source: &Source, ready: &Ready, hash: &str) -> Result<String> {
        self.check_repeat(hash)?;
        self.api.finish_within(READING);
        if let Source::Draft(id) = source {
            let now = self.api.draft(id)?;
            ensure!(
                now["message"]["raw"] == ready.message["raw"],
                "the draft changed in Gmail while it waited for approval: run this again to approve the new text"
            );
        }
        self.api.ready()?;
        let (id, letter) = (crate::google::random_state(), &ready.letter);
        self.append(json!({"action":"send-attempt", "attempt":id, "hash":hash,
            "to":joined(&letter.to), "cc":joined(&letter.cc), "subject":letter.subject}))
            .context("the attempt could not be logged")?;
        Ok(id)
    }

    /// Refuse a letter the log says went out lately, or may have at any time.
    fn check_repeat(&self, hash: &str) -> Result<()> {
        if self.again {
            return Ok(());
        }
        // A line cut inside a letter of its text must not make the others unreadable.
        let text = match std::fs::read(&self.log) {
            Ok(text) => String::from_utf8_lossy(&text).into_owned(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e).with_context(|| format!("reading {}", self.log.display())),
        };
        let (mut open, mut sent) = (Vec::new(), None);
        for e in text
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        {
            if e["hash"] != hash {
                continue;
            }
            match s(&e, "action") {
                "send-attempt" => open.push(e),
                "send" => {
                    open.clear();
                    sent = Some(s(&e, "at").to_string());
                }
                "send-failed" if e["outcome"] == "not sent" => {
                    open.retain(|a| a["attempt"] != e["attempt"]);
                }
                _ => {}
            }
        }
        if let Some(e) = open.last() {
            bail!(
                "an identical letter was submitted at {} and nothing says whether it arrived. \
                 Look in Gmail's Sent; if it is not there, use --again",
                s(e, "at")
            );
        }
        let since = chrono::Utc::now() - chrono::Duration::days(REPEAT_DAYS);
        if let Some(at) = sent
            && chrono::DateTime::parse_from_rfc3339(&at).map_or(true, |t| t > since)
        {
            bail!("an identical letter was sent at {at}. Use --again to send it once more");
        }
        Ok(())
    }

    fn append(&self, mut entry: Value) -> Result<()> {
        entry["at"] = json!(chrono::Utc::now().to_rfc3339());
        entry["account"] = json!(self.acct.name);
        if let Some(dir) = self.log.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let f = File::options().create(true).append(true).open(&self.log)?;
        put_line(f, &self.log, &entry.to_string())
    }

    /// `append` for what has happened already: a failure is said, not returned.
    fn record(&self, entry: Value) {
        if let Err(e) = self.append(entry) {
            note(&format!("Gmail answered, but logging it failed: {e:#}"));
        }
    }
}

/// One line into `log`, open as `f`: on the disk and read back before this returns.
fn put_line(mut f: File, log: &Path, line: &str) -> Result<()> {
    // A line some process was cut off in would swallow this one: start a fresh one.
    let cut = std::fs::read(log).is_ok_and(|l| l.last().is_some_and(|b| *b != b'\n'));
    // One write, so that two processes never mix their lines.
    f.write_all(format!("{}{line}\n", if cut { "\n" } else { "" }).as_bytes())?;
    f.sync_data()?;
    let held = std::fs::read(log)?;
    let found = held.split(|b| *b == b'\n').any(|l| l == line.as_bytes());
    ensure!(found, "{} does not hold the entry", log.display());
    Ok(())
}

/// What a failed submission leaves behind.
fn stopped(e: &anyhow::Error) -> Stopped {
    if e.is::<MaybeSubmitted>() {
        Stopped::Unknown
    } else {
        Stopped::NotSent
    }
}

/// A letter in the words the owner reads before it goes.
#[derive(Debug)]
struct Letter {
    from: Addr,
    to: Vec<Addr>,
    cc: Vec<Addr>,
    bcc: Vec<Addr>,
    reply_to: Vec<Addr>,
    subject: String,
    /// Name, size and hash of each attachment.
    files: Vec<(String, usize, String)>,
    body: String,
    /// Who it answers, and when they wrote.
    reply: Option<String>,
}

fn sha(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn joined(list: &[Addr]) -> String {
    let show = |a: &Addr| match a.name.is_empty() {
        true => a.email.clone(),
        false => format!("{} <{}>", a.name, a.email),
    };
    list.iter().map(show).collect::<Vec<_>>().join(", ")
}

impl Letter {
    /// A draft as Gmail holds it (`message` of `drafts.get` format=raw).
    fn parse(message: &Value) -> Result<Self> {
        use mail_parser::{HeaderName, MessageParser, PartKind, decoders::html::html_to_text};
        let raw = crate::attach::decode_b64(s(message, "raw"))?;
        let m = MessageParser::default()
            .parse(&raw)
            .context("unreadable draft")?;
        let list = |name: HeaderName<'static>| -> Vec<Addr> {
            m.headers()
                .all(name)
                .filter_map(|h| h.value().as_address())
                .flat_map(|l| l.mailboxes().collect::<Vec<_>>())
                .map(|a| Addr {
                    name: a.name().unwrap_or_default().to_string(),
                    email: a.address().unwrap_or_default().to_lowercase(),
                })
                .collect()
        };
        let mut from = list(HeaderName::From);
        ensure!(from.len() == 1, "the draft needs one From address");
        let letter = Self {
            from: from.remove(0),
            to: list(HeaderName::To),
            cc: list(HeaderName::Cc),
            bcc: list(HeaderName::Bcc),
            reply_to: list(HeaderName::ReplyTo),
            subject: m.subject().unwrap_or_default().to_string(),
            // Pictures inside the text are part of the body and not text: named here too.
            files: m
                .attachments()
                .chain(m.html_body().filter(|p| !p.is_text() && !p.is_attachment()))
                .map(|p| {
                    let name = p.attachment_name().unwrap_or("unnamed").to_string();
                    (name, p.decoded_len(), sha(p.raw_body()))
                })
                .collect(),
            // What the reader's client shows: the HTML version where there is one.
            body: m
                .html_body()
                .filter_map(|p| {
                    let text = p.text()?;
                    Some(match p.kind() {
                        PartKind::Html => html_to_text(&text),
                        _ => text.into_owned(),
                    })
                })
                .collect::<Vec<_>>()
                .join("\n"),
            reply: None,
        };
        ensure!(!letter.to.is_empty(), "the draft has nobody in To");
        Ok(letter)
    }

    /// The first recipients, for a title or a line of progress.
    fn whom(&self) -> String {
        let mut said = self
            .to
            .iter()
            .take(3)
            .map(|a| a.email.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        if self.to.len() > 3 {
            said.push_str(&format!(" and {} more", self.to.len() - 3));
        }
        said
    }

    fn preview(&self, mailbox: &str) -> String {
        let mut out = format!(
            "Mailbox: {mailbox}\nFrom: {}\nTo: {}\nCc: {}\n",
            joined(std::slice::from_ref(&self.from)),
            joined(&self.to),
            joined(&self.cc)
        );
        let files: Vec<String> = self
            .files
            .iter()
            .map(|(n, size, _)| format!("{n} ({} KB)", size.div_ceil(1024)))
            .collect();
        for (name, value) in [
            ("Bcc", joined(&self.bcc)),
            ("Reply-To", joined(&self.reply_to)),
            ("In reply to", self.reply.clone().unwrap_or_default()),
            ("Attachments", files.join(", ")),
        ] {
            if !value.is_empty() {
                out.push_str(&format!("{name}: {value}\n"));
            }
        }
        out.push_str(&format!("Subject: {}\n\n{}", self.subject, self.body));
        out
    }

    /// The same for the same letter, whether it comes from a file or from its draft.
    fn hash(&self, account: &str) -> String {
        let people = |list: &[Addr]| {
            let set: BTreeSet<String> = list.iter().map(|a| a.email.to_lowercase()).collect();
            json!(set)
        };
        let body = lf(&self.body);
        let body: Vec<&str> = body.trim().lines().map(str::trim_end).collect();
        let files: Vec<&String> = self.files.iter().map(|f| &f.2).collect();
        sha(json!([
            account,
            people(&self.to),
            people(&self.cc),
            people(&self.bcc),
            self.subject.trim(),
            body.join("\n"),
            files
        ])
        .to_string()
        .as_bytes())
    }
}

// Gmail has accepted the submission. A failed write must never trigger a retry.
fn report_success(mut out: impl Write, output: &str) {
    let _ = writeln!(out, "{output}");
}

// The web UI takes the message id, not the draft container id.
fn gmail_url(primary: &str, response: &Value, send: bool) -> String {
    let (folder, msg) = if send {
        ("sent", response)
    } else {
        ("drafts", &response["message"])
    };
    let id = msg["id"]
        .as_str()
        .or_else(|| msg["threadId"].as_str())
        .unwrap_or("");
    format!(
        "https://mail.google.com/mail/?authuser={}#{folder}/{}",
        pct(primary),
        pct(id)
    )
}

struct Mail<'a> {
    from: &'a str,
    name: &'a str,
    to: &'a str,
    cc: Option<&'a str>,
    subject: &'a str,
    body: &'a str,
}

impl Mail<'_> {
    fn letter(&self) -> Letter {
        Letter {
            from: Addr {
                name: self.name.to_string(),
                email: self.from.to_string(),
            },
            to: addresses(self.to),
            cc: addresses(self.cc.unwrap_or_default()),
            subject: self.subject.to_string(),
            body: self.body.to_string(),
            bcc: Vec::new(),
            reply_to: Vec::new(),
            files: Vec::new(),
            reply: None,
        }
    }

    fn request(&self, thread: Option<&Value>) -> Result<Value> {
        let raw = self.mime(thread)?;
        let mut message = json!({"raw": URL_SAFE_NO_PAD.encode(raw)});
        if let Some(thread) = thread {
            message["threadId"] = json!(thread["id"].as_str().context("missing Gmail thread id")?);
        }
        Ok(message)
    }

    fn mime(&self, thread: Option<&Value>) -> Result<String> {
        let email = address(self.from)?;
        let name = words(self.name)?;
        let from = if name.is_empty() {
            email.to_string()
        } else {
            let phrase = if name.starts_with("=?") {
                name
            } else {
                format!("\"{}\"", name.replace('\\', "\\\\").replace('"', "\\\""))
            };
            let fold = if phrase.len() + email.len() + 9 > 76 {
                "\r\n"
            } else {
                ""
            };
            format!("{phrase}{fold} <{email}>")
        };
        let mut raw = format!("From: {from}\r\nTo: {}\r\n", recipients(self.to)?);
        if let Some(cc) = self.cc {
            raw.push_str(&format!("Cc: {}\r\n", recipients(cc)?));
        }
        raw.push_str(&format!(
            "Subject: {}\r\nDate: {}\r\n",
            words(self.subject)?,
            chrono::Utc::now().to_rfc2822()
        ));
        if let Some(thread) = thread {
            raw.push_str(&reply_headers(thread)?);
        }
        raw.push_str("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n");
        let body = lf(self.body).replace('\n', "\r\n");
        // 57 bytes give exactly 76 base64 characters per MIME line.
        for chunk in body.as_bytes().chunks(57) {
            STANDARD.encode_string(chunk, &mut raw);
            raw.push_str("\r\n");
        }
        Ok(raw)
    }
}

fn lf(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

fn check(value: &str) -> Result<()> {
    ensure!(
        !value.chars().any(|c| c.is_control() && c != '\t'),
        "control character in mail header"
    );
    Ok(())
}

// Bare addresses only. A display name, comment or group cannot introduce extra recipients.
fn address(value: &str) -> Result<&str> {
    static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^[a-zA-Z0-9!#$%&'*+/=?^_`{|}~.-]+@[a-zA-Z0-9][a-zA-Z0-9.-]*$").unwrap()
    });
    check(value)?;
    let email = value.trim();
    ensure!(
        email.len() <= 254
            && EMAIL.is_match(email)
            && !email.starts_with('.')
            && !email.ends_with('.')
            && !email.contains(".@")
            && !email.contains("..")
            && email
                .rsplit_once('@')
                .is_some_and(|(local, _)| local.len() <= 64)
            && email.rsplit_once('@').is_some_and(|(_, d)| {
                d.split('.').all(|l| {
                    !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-')
                })
            }),
        "expected a bare email address"
    );
    Ok(email)
}

fn recipients(value: &str) -> Result<String> {
    Ok(value
        .split(',')
        .map(address)
        .collect::<Result<Vec<_>>>()?
        .join(",\r\n "))
}

/// RFC 2047 encoded words must be independently decodable. 42 UTF-8 bytes
/// leave room for the wrapper and the Subject field name on the first line.
fn words(mut value: &str) -> Result<String> {
    check(value)?;
    if value.is_ascii() && value.len() <= 68 && !value.contains("=?") {
        return Ok(value.to_string());
    }
    let mut out = String::new();
    while !value.is_empty() {
        let (part, rest) = value.split_at(value.floor_char_boundary(42));
        if !out.is_empty() {
            out.push_str("\r\n ");
        }
        out.push_str("=?UTF-8?B?");
        STANDARD.encode_string(part, &mut out);
        out.push_str("?=");
        value = rest;
    }
    Ok(out)
}

/// Gmail threads a reply only when its subject matches the thread's, ignoring `Re:`/`Fwd:`.
fn same_subject(thread: &Value, subject: &str) -> bool {
    fn base(s: &str) -> String {
        let mut s = s.trim();
        loop {
            let lower = s.to_ascii_lowercase();
            let Some(p) = ["re:", "fwd:", "fw:"]
                .into_iter()
                .find(|p| lower.starts_with(p))
            else {
                return s.to_lowercase();
            };
            s = s[p.len()..].trim_start();
        }
    }
    let first = thread["messages"].as_array().and_then(|m| m.first());
    first.is_some_and(|m| base(header(m, "Subject")) == base(subject))
}

/// The thread without drafts: our own review draft sits in it too.
fn real_messages(thread: &Value) -> impl Iterator<Item = &Value> {
    let draft = |m: &&Value| {
        m["labelIds"]
            .as_array()
            .is_some_and(|l| l.iter().any(|x| x == "DRAFT"))
    };
    let all = thread["messages"].as_array().into_iter().flatten();
    all.filter(move |m| !draft(m))
}

fn reply_headers(thread: &Value) -> Result<String> {
    let last = real_messages(thread).last().context("empty Gmail thread")?;
    // Unfold CRLF + whitespace only; a bare CR or LF stays and fails `check`.
    let unfold = |v: &str| v.replace("\r\n ", " ").replace("\r\n\t", " ");
    let parent = unfold(header(last, "Message-ID"));
    let mut refs = unfold(header(last, "References"));
    let fallback = refs.trim().is_empty();
    if fallback {
        refs = unfold(header(last, "In-Reply-To"));
    }
    check(&parent)?;
    check(&refs)?;
    let parent = parent.trim();
    ensure!(!parent.is_empty(), "last message has no Message-ID");
    let well_formed = |id: &&str| {
        id.len() <= 980
            && id
                .strip_prefix('<')
                .and_then(|v| v.strip_suffix('>'))
                .is_some_and(|inner| {
                    inner.contains('@')
                        && !inner.contains(['<', '>'])
                        && inner.bytes().all(|c| c.is_ascii_graphic())
                })
    };
    ensure!(well_formed(&parent), "invalid message id in thread");
    // Message IDs may be adjacent. Keep valid entries even in old, malformed lists.
    static ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<[^<>]*>").unwrap());
    let mut ids = ID
        .find_iter(&refs)
        .map(|m| m.as_str())
        .filter(well_formed)
        .collect::<Vec<_>>();
    // RFC 5322 §3.6.4 permits the fallback only for a single parent.
    if fallback && ids.len() != 1 {
        ids.clear();
    }
    ids.push(parent);
    Ok(format!(
        "In-Reply-To: {parent}\r\nReferences: {}\r\n",
        ids.join("\r\n ")
    ))
}

#[cfg(test)]
mod tests;
