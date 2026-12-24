//! Gmail send-as identities, plain-text drafts and explicitly confirmed delivery.

use std::fmt;
use std::io::{self, Write};
use std::sync::LazyLock;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use regex::Regex;
use serde_json::{Value, json};

use crate::approve::{Answer, Reply, note};
use crate::args::Args;
use crate::cli::{pretty, s};
use crate::google::{Google, MaybeSubmitted, pct};
use crate::parse::header;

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

/// The most time the reads before a submission may take together.
const READING: Duration = Duration::from_secs(30);
/// The most time the submission itself may take.
const SUBMITTING: Duration = Duration::from_secs(60);

fn run(a: &Args) -> Result<()> {
    let required = |key: &str| a.val(key).with_context(|| format!("send needs --{key}"));
    let account = required("account")?;
    let from = required("from")?;
    let from = address(from).context(InvalidFrom)?;
    let to = required("to")?;
    let subject = required("subject")?;
    let file = required("body-file")?;
    let body = std::fs::read_to_string(file).with_context(|| format!("reading {file} as UTF-8"))?;
    // Fail on bad input before any keychain or network work.
    recipients(to)?;
    if let Some(cc) = a.val("cc") {
        recipients(cc)?;
    }
    words(subject)?;
    let mut accts = crate::pick(Some(account))?;
    ensure!(accts.len() == 1, "send needs one account, not a group");
    let acct = accts.remove(0);
    let api = Google::connect_write(&acct)?;
    api.finish_within(READING);
    note(&format!(
        "Reading account {account} from Gmail, up to {} s, nothing sent yet",
        READING.as_secs()
    ));
    let list = api.send_as().context(Stopped::NotSent)?;
    let (aliases, primary) = checked_aliases(&list, &acct)?;
    let alias = sender(aliases, from)?;
    let message = Mail {
        from: s(alias, "sendAsEmail"),
        name: a.val("name").unwrap_or_else(|| s(alias, "displayName")),
        to,
        cc: a.val("cc"),
        subject,
        body: &body,
    };
    let thread = a
        .val("reply-to-thread")
        .map(|id| {
            ensure!(
                !id.is_empty()
                    && id
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')),
                "invalid thread id"
            );
            api.thread_headers(id).context(Stopped::NotSent)
        })
        .transpose()?;
    if let Some(thread) = &thread {
        ensure!(
            same_subject(thread, subject),
            "--subject must match the thread's subject (Gmail will not thread it otherwise)"
        );
    }
    let request = message.request(thread.as_ref())?;
    let send = a.on("yes");
    message.confirm_send(send, crate::approve::decide)?;
    note(&format!("Submitting the letter to {to}"));
    api.finish_within(SUBMITTING);
    let response = api.submit(request, send).map_err(|e| {
        let stopped = stopped(&e);
        e.context(format!("to {to}, \"{subject}\""))
            .context(stopped)
    })?;
    let id = s(&response, "id");
    let action = if send { "send" } else { "draft" };
    let url = gmail_url(primary.unwrap_or("0"), &response, send);
    if let Err(e) = crate::act::log(
        &json!({"at":chrono::Utc::now().to_rfc3339(), "action":action,
        "account":account,"ids":[id]}),
    ) {
        let _ = writeln!(
            io::stderr().lock(),
            "Gmail succeeded, but logging failed: {e:#}"
        );
    }
    let output = if a.on("json") {
        let result =
            json!({"action":action, "account":account, "from":message.from, "id":id, "url":url});
        pretty(&result)
    } else {
        format!("{} {id}\n{url}", if send { "sent" } else { "draft" })
    };
    report_success(io::stdout().lock(), &output);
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
    fn confirm_send(
        &self,
        send: bool,
        confirm: impl FnOnce(&str, &str, &str) -> Result<Reply>,
    ) -> Result<()> {
        if !send {
            return Ok(());
        }
        let from = if self.name.is_empty() {
            self.from.to_owned()
        } else {
            format!("{} <{}>", self.name, self.from)
        };
        let preview = format!(
            "From: {from}\nTo: {}\nCc: {}\nSubject: {}\n\n{}",
            self.to,
            self.cc.unwrap_or_default(),
            self.subject,
            self.body
        );
        let title = format!("Send this email to {}?", self.to);
        let reply = confirm("send", &title, &preview)?;
        if let Some(why) = reply.refusal() {
            return Err(anyhow!(why).context(match reply.answer {
                Answer::Refused => Stopped::Declined,
                _ => Stopped::NoAnswer,
            }));
        }
        Ok(())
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
        let body = self
            .body
            .replace("\r\n", "\n")
            .replace('\r', "\n")
            .replace('\n', "\r\n");
        // 57 bytes give exactly 76 base64 characters per MIME line.
        for chunk in body.as_bytes().chunks(57) {
            STANDARD.encode_string(chunk, &mut raw);
            raw.push_str("\r\n");
        }
        Ok(raw)
    }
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

fn reply_headers(thread: &Value) -> Result<String> {
    let last = thread["messages"]
        .as_array()
        .and_then(|m| {
            // Our own review draft sits in the thread; reply to the last real message.
            m.iter().rev().find(|m| {
                !m["labelIds"]
                    .as_array()
                    .is_some_and(|l| l.iter().any(|x| x == "DRAFT"))
            })
        })
        .context("empty Gmail thread")?;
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
mod tests {
    use super::*;
    use mail_parser::MessageParser;

    fn mail() -> Mail<'static> {
        Mail {
            from: "team@example.org",
            name: "Équipe de Montréal — команда проекта 🌱",
            to: "a@example.org, b+work@example.org",
            cc: Some("copy@example.org"),
            subject: "План на пятницу — café и встреча в 東京 📅",
            body: "Добрый день!\nHello!\r\nこんにちは\rLast line",
        }
    }

    #[test]
    fn configured_email_must_match_the_primary_even_with_a_verified_alias() {
        let mut acct =
            crate::parse_accounts("[accounts.work]\ngws = 'work'\nemail = 'team@example.org'")
                .unwrap()
                .remove(0);
        let list = json!({"sendAs":[
            {"sendAsEmail":"other@example.org","isPrimary":true},
            {"sendAsEmail":"team@example.org","verificationStatus":"accepted"}
        ]});
        assert!(checked_aliases(&list, &acct).is_err());
        assert!(checked_aliases(&json!({"sendAs":[list["sendAs"][1]]}), &acct).is_err());
        acct.email = Some("OTHER@example.org".into());
        let (aliases, primary) = checked_aliases(&list, &acct).unwrap();
        assert_eq!(primary, Some("other@example.org"));
        assert!(sender(aliases, "team@example.org").is_ok());
        acct.email = None;
        assert!(checked_aliases(&list, &acct).is_ok());
    }

    #[test]
    fn only_delivery_requires_approval_of_the_full_message() {
        let m = mail();
        m.confirm_send(false, |_, _, _| panic!("draft asked for approval"))
            .unwrap();
        let declined = m.confirm_send(true, |action, title, preview| {
            assert_eq!(action, "send");
            assert_eq!(title, format!("Send this email to {}?", m.to));
            assert_eq!(
                preview,
                format!(
                    "From: {} <team@example.org>\nTo: a@example.org, b+work@example.org\nCc: copy@example.org\nSubject: {}\n\n{}",
                    m.name, m.subject, m.body
                )
            );
            Ok(Answer::Refused.into())
        });
        let e = declined.unwrap_err();
        assert!(format!("{e:#}").contains("declined"));
        assert_eq!(e.downcast_ref(), Some(&Stopped::Declined));
        let silent = m.confirm_send(true, |_, _, _| Ok(Answer::TimedOut.into()));
        let e = silent.unwrap_err();
        assert!(format!("{e:#}").contains("nobody answered"));
        assert_eq!(e.downcast_ref(), Some(&Stopped::NoAnswer));
        m.confirm_send(true, |_, _, _| Ok(Answer::Approved.into()))
            .unwrap();
    }

    #[test]
    fn closed_output_does_not_fail_an_accepted_submission() {
        let mut output = Vec::new();
        report_success(&mut output, "sent abc");
        assert_eq!(output, b"sent abc\n");

        let (reader, writer) = io::pipe().unwrap();
        drop(reader);
        report_success(writer, "sent abc");
    }

    #[test]
    fn sender_must_be_primary_or_accepted_even_if_default() {
        let list = json!({"sendAs":[
            {"sendAsEmail":"primary@example.org","isPrimary":true},
            {"sendAsEmail":"team@example.org","displayName":"Team","verificationStatus":"accepted"},
            {"sendAsEmail":"new@example.org","isDefault":true,"verificationStatus":"pending"},
            {"sendAsEmail":"missing@example.org"},
            {"sendAsEmail":"loud@example.org","verificationStatus":"ACCEPTED"}
        ]});
        let aliases = list["sendAs"].as_array().unwrap();
        assert!(sender(aliases, "loud@example.org").is_ok());
        assert!(sender(aliases, "primary@example.org").is_ok());
        let team = sender(aliases, "TEAM@example.org").unwrap();
        assert_eq!(team["displayName"], "Team");
        assert_eq!(team["sendAsEmail"], "team@example.org");
        for from in [
            "new@example.org",
            "missing@example.org",
            "unknown@example.org",
            "team@example.org\n",
        ] {
            assert!(sender(aliases, from).unwrap_err().is::<InvalidFrom>());
        }
    }

    #[test]
    fn draft_url_opens_the_message_in_the_primary_mailbox() {
        let draft = json!({"id":"r-1234", "message":{"id":"abc","threadId":"def"}});
        assert_eq!(
            gmail_url("me+work@example.org", &draft, false),
            "https://mail.google.com/mail/?authuser=me%2Bwork%40example.org#drafts/abc"
        );
    }

    #[test]
    fn ascii_name_is_quoted_and_recipients_must_be_bare_addresses() {
        let m = Mail {
            name: r#"Doe, "Jane""#,
            cc: None,
            ..mail()
        };
        let raw = m.mime(None).unwrap();
        assert!(!raw.contains("\r\nCc:"));
        let parsed = MessageParser::default().parse(raw.as_bytes()).unwrap();
        assert_eq!(
            parsed.from().unwrap().mailboxes().next().unwrap().name(),
            Some(m.name)
        );
        for bad in [
            "",
            "a@example..org",
            "a@-example.org",
            "a@example-.org",
            "a@example.org.",
            "a@example.org,",
            "Jane <jane@example.org>",
            "a@example.org b@example.org",
        ] {
            assert!(recipients(bad).is_err());
        }
    }

    #[test]
    fn mime_round_trips_and_uses_crlf() {
        let m = mail();
        let request = m.request(None).unwrap();
        assert!(request.get("threadId").is_none());
        let raw = crate::parse::decode(s(&request, "raw"));
        assert!(raw.is_ascii());
        assert!(!raw.replace("\r\n", "").contains(['\r', '\n']));
        assert!(raw.ends_with("\r\n"));
        let (headers, body) = raw.split_once("\r\n\r\n").unwrap();
        assert!(headers.contains("From: =?UTF-8?B?"));
        assert!(headers.contains("Subject: =?UTF-8?B?"));
        assert!(headers.contains("Content-Type: text/plain; charset=UTF-8"));
        assert!(body.lines().all(|line| line.len() <= 76));
        let parsed = MessageParser::default().parse(raw.as_bytes()).unwrap();
        let from = parsed.from().unwrap().mailboxes().next().unwrap();
        assert_eq!(from.name(), Some(m.name));
        assert_eq!(from.address(), Some(m.from));
        assert_eq!(parsed.subject(), Some(m.subject));
        assert_eq!(parsed.to().unwrap().mailboxes().count(), 2);
        assert_eq!(parsed.cc().unwrap().mailboxes().count(), 1);
        assert!(parsed.date().is_some());
        assert!(parsed.message_id().is_none());
        assert_eq!(
            parsed.body_text(0).unwrap(),
            "Добрый день!\r\nHello!\r\nこんにちは\r\nLast line"
        );
    }

    #[test]
    fn rejects_newlines_before_trimming_encoding_or_folding() {
        for newline in ["\r", "\n", "\r\n"] {
            let bad = format!("a@example.org{newline}");
            for m in [
                Mail {
                    from: &bad,
                    ..mail()
                },
                Mail {
                    name: &bad,
                    ..mail()
                },
                Mail { to: &bad, ..mail() },
                Mail {
                    cc: Some(&bad),
                    ..mail()
                },
                Mail {
                    subject: &bad,
                    ..mail()
                },
            ] {
                assert!(m.request(None).is_err());
            }
            for field in ["Message-ID", "References", "In-Reply-To"] {
                let thread = json!({"id":"123", "messages":[{"payload":{"headers":[
                    {"name":field, "value":format!("<id@example.org>{newline}Bcc: hidden@example.org")},
                    {"name":"Message-ID","value":"<ok@example.org>"}
                ]}}]});
                assert!(mail().request(Some(&thread)).is_err());
            }
        }
    }

    #[test]
    fn reply_subject_must_match_thread() {
        let thread = json!({"messages":[{"payload":{"headers":[{"name":"Subject","value":"Quarterly plan"}]}}]});
        assert!(same_subject(&thread, "Re: quarterly PLAN"));
        assert!(same_subject(&thread, "RE: Fwd: Quarterly plan"));
        assert!(!same_subject(&thread, "Hello"));
        assert!(recipients(&format!("a@{}.org", "x".repeat(64))).is_err());
        assert!(recipients(&format!("{}@example.org", "x".repeat(65))).is_err());
    }

    #[test]
    fn references_allow_adjacent_ids_but_fallback_requires_a_single_id() {
        let headers = |field: &str, value: &str| {
            reply_headers(&json!({"messages":[{"payload":{"headers":[
                {"name":"Message-ID","value":"<parent@example.org>"},
                {"name":field,"value":value}
            ]}}]}))
            .unwrap()
        };
        let pair = "<a@example.org><b@example.org>";
        assert!(headers("References", pair).contains(
            "References: <a@example.org>\r\n <b@example.org>\r\n <parent@example.org>\r\n"
        ));
        assert!(
            headers("In-Reply-To", "<a@example.org>")
                .contains("References: <a@example.org>\r\n <parent@example.org>\r\n")
        );
        for multiple in [pair, "<a@example.org> <b@example.org>"] {
            assert!(
                headers("In-Reply-To", multiple).contains("References: <parent@example.org>\r\n")
            );
        }
    }

    #[test]
    fn replies_reference_the_last_message_and_its_ancestors() {
        let thread = json!({"id":"abc", "messages":[
            {"payload":{"headers":[{"name":"Message-ID","value":"<first@example.org>"}]}},
            {"payload":{"headers":[{"name":"message-id","value":"<last@example.org>"},
                {"name":"References","value":"<first@example.org> <middle@example.org>"}]}}
        ]});
        let request = mail().request(Some(&thread)).unwrap();
        assert_eq!(request["threadId"], "abc");
        let raw = crate::parse::decode(s(&request, "raw"));
        let parsed = MessageParser::default().parse(raw.as_bytes()).unwrap();
        assert_eq!(
            parsed.in_reply_to().unwrap().first(),
            Some("last@example.org")
        );
        assert_eq!(
            parsed.references().unwrap().iter().collect::<Vec<_>>(),
            [
                "first@example.org",
                "middle@example.org",
                "last@example.org"
            ]
        );
        let drafted = json!({"id":"abc","messages":[
            {"labelIds":["SENT"],"payload":{"headers":[
                {"name":"Message-ID","value":"<real@example.org>"},
                {"name":"References","value":"<a@example.org>\r\n <b@example.org>"}]}},
            {"labelIds":["DRAFT"],"payload":{"headers":[{"name":"Message-ID","value":"<draft@example.org>"}]}}]});
        let raw = mail().mime(Some(&drafted)).unwrap();
        assert!(raw.contains("In-Reply-To: <real@example.org>"));
        assert!(raw.contains("<a@example.org>\r\n <b@example.org>\r\n <real@example.org>"));
        let odd = json!({"id":"abc","messages":[{"payload":{"headers":[
            {"name":"Message-ID","value":"<last@example.org>"},
                {"name":"References","value":"bare@example.org <ok@example.org>"}]}}]});
        let raw = mail().mime(Some(&odd)).unwrap();
        assert!(raw.contains("References: <ok@example.org>\r\n <last@example.org>"));
        assert!(
            mail()
                .request(Some(&json!({"id":"abc","messages":[{}]})))
                .is_err()
        );
    }
}
