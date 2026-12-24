//! Tests of `send.rs`, against a fake Gmail on a local port.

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

/// Everything a send touches: a fake Gmail and a log in a temp dir.
struct World {
    dir: tempfile::TempDir,
    acct: crate::Account,
    api: Google,
    seen: crate::google::fake::Seen,
    again: bool,
    handover: bool,
}

/// Gmail for me@example.org with a verified alias. `on` answers first; None from it hangs up.
fn world(on: impl Fn(&str) -> Option<(u16, Value)> + Send + Sync + 'static) -> World {
    let (api, seen) = crate::google::fake::gmail(move |what, _| match on(what) {
        Some((404, _)) if what == "GET settings/sendAs" => Some((
            200,
            json!({"sendAs":[
                {"sendAsEmail":"me@example.org","isPrimary":true},
                {"sendAsEmail":"team@example.org","verificationStatus":"accepted"}
            ]}),
        )),
        other => other,
    });
    let acct = crate::parse_accounts("[accounts.work]\ngws = 'work'\nemail = 'me@example.org'")
        .unwrap()
        .remove(0);
    World {
        dir: tempfile::tempdir().unwrap(),
        acct,
        api,
        seen,
        again: false,
        handover: false,
    }
}

const NOT_HERE: Option<(u16, Value)> = Some((404, Value::Null));

/// Gmail that takes every submission.
fn takes_all(what: &str) -> Option<(u16, Value)> {
    match what {
        "POST messages/send" | "POST drafts" => Some((200, json!({"id":"m1","threadId":"t1"}))),
        _ => NOT_HERE,
    }
}

fn yes(_: &Page) -> Result<Reply> {
    Ok(Answer::Approved.into())
}

/// The page as one text: `To: Jane`, a line each, then the letter.
fn whole(page: &Page) -> String {
    let line = |(k, v): &(String, String)| format!("{}: {v}\n", k.trim_start_matches(['!', '^']));
    page.facts.iter().map(line).collect::<String>() + "\n" + &page.body
}

fn letter(body: &str) -> Source<'static> {
    Source::File {
        from: "team@example.org",
        name: None,
        to: "Jane@example.org",
        cc: None,
        subject: "Plan",
        body: body.to_string(),
        thread: None,
    }
}

fn why(r: Result<Done>) -> (Stopped, String) {
    let e = r.unwrap_err();
    (*e.downcast_ref::<Stopped>().unwrap(), format!("{e:#}"))
}

impl World {
    fn log(&self) -> PathBuf {
        self.dir.path().join("actions.jsonl")
    }

    fn send(&self, source: &Source, confirm: &dyn Fn(&Page) -> Result<Reply>) -> Result<Done> {
        self.desk(confirm).handle(source, true)
    }

    fn desk<'a>(&'a self, confirm: &'a dyn Fn(&Page) -> Result<Reply>) -> Desk<'a> {
        Desk {
            acct: &self.acct,
            api: &self.api,
            log: self.log(),
            confirm,
            again: self.again,
            handover: self.handover,
        }
    }

    /// The bodies of the letters that left.
    fn sent(&self) -> Vec<Value> {
        let seen = self.seen.lock().unwrap();
        let sends = |w: &str| matches!(w, "POST messages/send" | "POST drafts/send");
        let of = seen.iter().filter(|(w, _)| sends(w));
        of.map(|(_, body)| body.clone()).collect()
    }

    /// How many submissions reached Gmail.
    fn posts(&self) -> usize {
        let seen = self.seen.lock().unwrap();
        seen.iter().filter(|(w, _)| w.starts_with("POST ")).count()
    }
}

#[test]
fn a_letter_whose_answer_was_lost_is_not_sent_again() {
    let mut w = world(|what| match what {
        "POST messages/send" => None,
        _ => NOT_HERE,
    });
    let (stopped, said) = why(w.send(&letter("Hello"), &yes));
    assert_eq!(stopped, Stopped::Unknown);
    assert!(
        said.contains("jane@example.org") && said.contains("Plan"),
        "{said}"
    );
    let log = std::fs::read_to_string(w.log()).unwrap();
    assert!(
        log.contains("send-attempt") && log.contains("\"unknown\""),
        "{log}"
    );
    assert_eq!(w.posts(), 1);

    let asked = |_: &Page| panic!("asked to approve a letter that may have arrived");
    let (stopped, said) = why(w.send(&letter("Hello"), &asked));
    assert_eq!(stopped, Stopped::NotSent);
    assert!(said.contains("--again"), "{said}");
    // Killed before the outcome was written: the same.
    std::fs::write(w.log(), log.lines().next().unwrap().to_string() + "\n").unwrap();
    assert_eq!(why(w.send(&letter("Hello"), &asked)).0, Stopped::NotSent);
    assert_eq!(w.posts(), 1);

    w.again = true;
    assert_eq!(why(w.send(&letter("Hello"), &yes)).0, Stopped::Unknown);
    assert_eq!(w.posts(), 2);
}

#[test]
fn an_attempt_logged_after_a_torn_line_is_remembered() {
    // Cut off after a brace, and inside a two-byte letter.
    for torn in [&b"{\"action\":\"archive\""[..], b"{\"subject\":\"\xd0"] {
        let w = world(|what| match what {
            "POST messages/send" => None,
            _ => NOT_HERE,
        });
        std::fs::write(w.log(), torn).unwrap();
        assert_eq!(why(w.send(&letter("Hello"), &yes)).0, Stopped::Unknown);
        // Killed before the outcome was written.
        let log = std::fs::read(w.log()).unwrap();
        let lines: Vec<&[u8]> = log.split_inclusive(|b| *b == b'\n').collect();
        std::fs::write(w.log(), lines[..lines.len() - 1].concat()).unwrap();
        let (stopped, said) = why(w.send(&letter("Hello"), &yes));
        assert_eq!(stopped, Stopped::NotSent);
        assert!(said.contains("--again"), "{said}");
        assert_eq!(w.posts(), 1);
    }
}

#[test]
fn an_entry_the_log_does_not_hold_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let (log, moved) = (dir.path().join("log"), dir.path().join("moved"));
    let open = |p: &Path| std::fs::File::options().create(true).append(true).open(p);
    put_line(open(&log).unwrap(), &log, "{\"attempt\":1}").unwrap();
    // Rotated between the open and the write: the line went to the file of before.
    let f = open(&log).unwrap();
    std::fs::rename(&log, &moved).unwrap();
    open(&log).unwrap();
    let e = put_line(f, &log, "{\"attempt\":2}").unwrap_err();
    assert!(e.to_string().contains("does not hold the entry"), "{e:#}");
}

#[test]
fn an_identical_letter_goes_out_once_a_week() {
    let w = world(takes_all);
    assert_eq!(w.send(&letter("Hello"), &yes).unwrap().id(), "m1");
    let (stopped, said) = why(w.send(&letter("Hello \r\n"), &yes));
    assert_eq!(stopped, Stopped::NotSent);
    assert!(said.contains("was sent at"), "{said}");
    w.send(&letter("Hello again"), &yes).unwrap();
    // Sent by another process while this one waited for approval.
    let raced = |_: &Page| {
        w.send(&letter("Race"), &yes)
            .map(|_| Answer::Approved.into())
    };
    assert_eq!(why(w.send(&letter("Race"), &raced)).0, Stopped::NotSent);
    assert_eq!(w.posts(), 3);

    let old = (chrono::Utc::now() - chrono::Duration::days(8)).to_rfc3339();
    let aged: Vec<String> = std::fs::read_to_string(w.log())
        .unwrap()
        .lines()
        .map(|l| {
            let mut e: Value = serde_json::from_str(l).unwrap();
            e["at"] = json!(old);
            e.to_string()
        })
        .collect();
    std::fs::write(w.log(), aged.join("\n") + "\n").unwrap();
    w.send(&letter("Hello"), &yes).unwrap();
}

#[test]
fn a_refused_submission_may_be_tried_again() {
    let w = world(|what| match what {
        "POST messages/send" => Some((429, json!({"error":"slow down"}))),
        _ => NOT_HERE,
    });
    for posts in 1..3 {
        let (stopped, said) = why(w.send(&letter("Hello"), &yes));
        assert_eq!(stopped, Stopped::NotSent);
        assert!(
            said.starts_with("Nothing was sent") && said.contains("429"),
            "{said}"
        );
        assert_eq!(w.posts(), posts);
    }
    // The same words for a draft.
    let drafted = w.desk(&yes).handle(&letter("Hello"), false);
    assert_eq!(why(drafted).0, Stopped::NotSent);
}

#[test]
fn nothing_is_submitted_that_cannot_be_logged() {
    let mut w = world(takes_all);
    w.again = true;
    std::fs::create_dir(w.log()).unwrap();
    assert_eq!(why(w.send(&letter("Hello"), &yes)).0, Stopped::NotSent);
    w.again = false;
    assert_eq!(why(w.send(&letter("Hello"), &yes)).0, Stopped::NotSent);
    assert_eq!(w.posts(), 0);
}

#[test]
fn an_approved_draft_is_sent_as_it_is_in_gmail() {
    let raw = |body: &str| {
        let text = format!(
            "From: Team <team@example.org>\r\nTo: jane@example.org\r\nBcc: boss@example.org\r\n\
             Subject: Plan\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n\
             --b\r\nContent-Type: text/plain\r\n\r\n{body}\r\n\
             --b\r\nContent-Type: image/png; name=\"scan.png\"\r\n\
             Content-Disposition: inline\r\n\r\nPNG\r\n\
             --b\r\nContent-Type: application/pdf\r\n\
             Content-Disposition: attachment; filename=\"plan.pdf\"\r\n\r\nPDF\r\n--b--\r\n"
        );
        URL_SAFE_NO_PAD.encode(text)
    };
    let held = std::sync::Arc::new(std::sync::Mutex::new(raw("Edited in Gmail")));
    let gmail = held.clone();
    let mut w = world(move |what| match what {
        "GET drafts/d1" => Some((
            200,
            json!({"id":"d1","message":{"id":"m0","raw":*gmail.lock().unwrap()}}),
        )),
        "POST drafts/send" => Some((200, json!({"id":"m1"}))),
        _ => NOT_HERE,
    });
    let draft = Source::Draft("d1");

    // Edited again while the window was open.
    let edited = |_: &Page| {
        *held.lock().unwrap() = raw("Another text");
        Ok(Answer::Approved.into())
    };
    let (stopped, said) = why(w.send(&draft, &edited));
    assert_eq!(stopped, Stopped::NotSent);
    assert!(said.contains("changed in Gmail"), "{said}");
    assert_eq!(w.posts(), 0);

    let read = |page: &Page| {
        let preview = whole(page);
        for part in [
            "Another text",
            "To: jane@example.org",
            "Bcc: boss@example.org",
            "plan.pdf",
            "scan.png",
        ] {
            assert!(preview.contains(part), "{part} in {preview}");
        }
        Ok(Answer::Approved.into())
    };
    w.send(&draft, &read).unwrap();
    let approved = json!({"id":"d1", "message":{"raw": raw("Another text")}});
    assert_eq!(w.sent(), [approved]);
    assert_eq!(why(w.send(&draft, &yes)).0, Stopped::NotSent);

    // Someone else's address in From.
    w.again = true;
    let text = "From: x@example.org\r\nTo: jane@example.org\r\n\r\nHi";
    *held.lock().unwrap() = URL_SAFE_NO_PAD.encode(text);
    assert!(w.send(&draft, &yes).unwrap_err().is::<InvalidFrom>());
}

/// The owner corrects the text in the window, and that is the letter: from a file or a draft.
#[test]
fn a_text_changed_in_the_window_is_the_one_that_leaves() {
    let text = "From: Team <team@example.org>\r\nTo: jane@example.org\r\nIn-Reply-To: <x@y>\r\n\
                Content-Type: text/plain;\r\n charset=utf-8\r\nSubject: Plan\r\n\r\nHelo";
    let raw = URL_SAFE_NO_PAD.encode(text);
    let w = world(move |what| match what {
        "GET drafts/d1" => Some((200, json!({"id":"d1","message":{"raw":raw}}))),
        "POST drafts/send" => Some((200, json!({"id":"m1"}))),
        _ => takes_all(what),
    });
    let fix = |page: &Page| {
        assert!(page.editable);
        let text = Some("Hello, Jane\nПривет".to_string());
        Ok(Reply {
            text,
            ..Reply::from(Answer::Approved)
        })
    };
    for (source, call) in [
        (letter("Helo"), "POST messages/send"),
        (Source::Draft("d1"), "POST drafts/send"),
    ] {
        w.send(&source, &fix).unwrap();
        let seen = w.seen.lock().unwrap();
        let (_, sent) = seen.iter().rev().find(|(what, _)| what == call).unwrap();
        let message = if call == "POST drafts/send" {
            &sent["message"]
        } else {
            sent
        };
        let left = Letter::parse(message).unwrap();
        assert_eq!(
            left.body.replace("\r\n", "\n").trim(),
            "Hello, Jane\nПривет"
        );
        assert_eq!(
            (left.whom().as_str(), left.subject.as_str()),
            ("jane@example.org", "Plan")
        );
        assert_eq!(left.from.email, "team@example.org");
        let raw = crate::attach::decode_b64(s(message, "raw")).unwrap();
        let raw = String::from_utf8(raw).unwrap();
        assert_eq!(raw.matches("Content-Type").count(), 1, "{raw}");
        assert_eq!(
            raw.contains("In-Reply-To: <x@y>"),
            call == "POST drafts/send"
        );
        drop(seen);
        std::fs::remove_file(w.log()).unwrap();
    }
    // The letter that left is the one that is not sent twice, and an emptied one does not leave.
    w.send(&letter("Helo"), &fix).unwrap();
    assert_eq!(why(w.send(&letter("Helo"), &fix)).0, Stopped::NotSent);
    let empty = |_: &Page| {
        let text = Some(" \n".to_string());
        Ok(Reply {
            text,
            ..Reply::from(Answer::Approved)
        })
    };
    assert!(why(w.send(&letter("Other"), &empty)).1.contains("deleted"));
}

/// Its text is not the whole of a letter with an HTML version or a file.
#[test]
fn only_a_plain_letter_can_be_changed_in_the_window() {
    let of = |head: &str| super::body::editable(format!("To: a@x.org\r\n{head}\r\nHi").as_bytes());
    assert!(of("") && of("content-type: Text/Plain; charset=utf-8\r\n"));
    assert!(!of("Content-Type: text/html\r\n"));
    assert!(!of("Content-Type:\r\n multipart/mixed; boundary=b\r\n"));
    for file in [
        "Content-Disposition: attachment\r\n",
        "Content-Disposition:\r\n attachment; filename=\"invoice.txt\"\r\n",
        "Content-Type: text/plain; name=\"invoice.txt\"\r\n",
        "Content-Type : text/html\r\n",
    ] {
        assert!(!of(file), "{file}");
    }
}

/// Both versions of a letter leave, so a price in the plain one cannot hide behind the HTML.
#[test]
fn a_draft_that_says_two_things_shows_both() {
    let preview = |plain: &str| {
        let text = format!(
            "From: team@example.org\r\nTo: jane@example.org\r\n\
             Content-Type: multipart/alternative; boundary=b\r\n\r\n\
             --b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{plain}\r\n\
             --b\r\nContent-Type: text/html; charset=utf-8\r\n\r\n\
             <p>Approved for <b>$100</b>, <a href=\"https://x.org/a\">see here</a></p>\r\n--b--\r\n"
        );
        let raw = URL_SAFE_NO_PAD.encode(text);
        Letter::parse(&json!({"raw": raw})).unwrap().body
    };
    let two = preview("Approved for $10,000, see here");
    assert!(two.contains("$100,") && two.contains("$10,000"), "{two}");
    for other in ["$1,00", "-$100", "- $100", "€100", "$1*00"] {
        let shown = preview(&format!("Approved for {other}, see here"));
        assert!(shown.contains(other), "{shown}");
    }
    // As Gmail writes the plain version of its own HTML.
    let one = preview("Approved for *$100*, see here <https://x.org/a>");
    assert_eq!(one.matches("Approved").count(), 1, "{one}");
}

#[test]
fn a_draft_edited_after_the_last_look_leaves_as_it_was_approved() {
    let raw = |body: &str| {
        let text = format!("From: team@example.org\r\nTo: jane@example.org\r\n\r\n{body}");
        URL_SAFE_NO_PAD.encode(text)
    };
    let reads = std::sync::atomic::AtomicUsize::new(0);
    let w = world(move |what| match what {
        "GET drafts/d1" => {
            // Both reads see the approved text; the edit comes right after them.
            let n = reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let now = raw(if n < 2 { "Approved" } else { "Edited" });
            let message = json!({"id":"m0","threadId":"t1","raw":now});
            Some((200, json!({"id":"d1","message":message})))
        }
        "GET threads/t1" => Some((
            200,
            json!({"id":"t1","messages":[{"payload":{"headers":[
                {"name":"From","value":"jane@example.org"}]}}]}),
        )),
        "POST drafts/send" => Some((200, json!({"id":"m1"}))),
        _ => NOT_HERE,
    });
    w.send(&Source::Draft("d1"), &yes).unwrap();
    let body = w.sent().remove(0)["message"].take();
    // What Gmail delivers: the text in the request, or the draft of that moment without one.
    let text = crate::parse::decode(s(&body, "raw"));
    assert!(text.ends_with("\r\n\r\nApproved"), "{body}");
    assert_eq!(body["threadId"], "t1", "still an answer in its thread");
}

#[test]
fn a_draft_whose_answer_was_lost_is_not_sent_again() {
    for answer in [None, Some((503, json!({"error":"backendError"})))] {
        let w = world(move |what| match what {
            "GET drafts/d1" => {
                let text = "From: team@example.org\r\nTo: jane@example.org\r\n\r\nHello";
                let raw = URL_SAFE_NO_PAD.encode(text);
                Some((200, json!({"id":"d1","message":{"id":"m0","raw":raw}})))
            }
            "POST drafts/send" => answer.clone(),
            _ => NOT_HERE,
        });
        let draft = Source::Draft("d1");
        assert_eq!(why(w.send(&draft, &yes)).0, Stopped::Unknown);
        assert_eq!(w.posts(), 1);
        let asked = |_: &Page| panic!("asked to approve a letter that may have arrived");
        let (stopped, said) = why(w.send(&draft, &asked));
        assert_eq!(stopped, Stopped::NotSent);
        assert!(said.contains("--again"), "{said}");
        assert_eq!(w.posts(), 1);
    }
}

#[test]
fn a_reviewed_draft_and_its_file_are_one_letter() {
    let m = mail();
    let request = m.request(None).unwrap();
    let draft = Letter::parse(&request).unwrap();
    assert_eq!(draft.hash("work"), m.letter().hash("work"));
    assert_ne!(draft.hash("work"), m.letter().hash("home"));
    let other = Mail { cc: None, ..mail() };
    assert_ne!(draft.hash("work"), other.letter().hash("work"));
}

#[test]
fn only_delivery_requires_approval_of_the_full_message() {
    let w = world(takes_all);
    let never = |_: &Page| panic!("draft asked for approval");
    w.desk(&never).handle(&letter("Hello"), false).unwrap();
    assert_eq!(w.posts(), 1);
    let m = mail();
    let source = Source::File {
        from: m.from,
        name: Some(m.name),
        to: m.to,
        cc: m.cc,
        subject: m.subject,
        body: m.body.to_string(),
        thread: None,
    };
    let answer = |answer: Answer| {
        move |page: &Page| {
            let (title, preview) = (page.title.as_str(), whole(page));
            assert_eq!(
                title,
                "Send this email to a@example.org, b+work@example.org?"
            );
            let m = mail();
            assert_eq!(
                preview,
                format!(
                    "To: a@example.org, b+work@example.org\nSubject: {}\nCc: copy@example.org\nFrom: {} <team@example.org>\nMailbox: work (me@example.org)\n\n{}",
                    m.subject, m.name, m.body
                )
            );
            Ok(answer.clone().into())
        }
    };
    let (stopped, said) = why(w.send(&source, &answer(Answer::Refused)));
    assert_eq!((stopped, stopped.code()), (Stopped::Declined, 4));
    assert!(said.contains("declined"), "{said}");
    let (stopped, said) = why(w.send(&source, &answer(Answer::TimedOut)));
    assert_eq!((stopped, stopped.code()), (Stopped::NoAnswer, 5));
    assert!(said.contains("nobody answered"), "{said}");
    assert_eq!(w.posts(), 1);
    w.send(&source, &answer(Answer::Approved)).unwrap();
    assert_eq!(w.posts(), 2);
}

#[test]
fn a_reply_goes_to_somebody_in_the_thread() {
    let mut w = world(|what| match what {
        "GET threads/t1" => Some((
            200,
            json!({"id":"t1","messages":[
                {"payload":{"headers":[
                    {"name":"Subject","value":"Plan"},
                    {"name":"From","value":"Me <me@example.org>"},
                    {"name":"To","value":"Jane <jane@example.org>"},
                    {"name":"Message-ID","value":"<1@example.org>"}]}},
                {"payload":{"headers":[
                    {"name":"Subject","value":"Re: Plan"},
                    {"name":"From","value":"Jane <jane@example.org>"},
                    {"name":"To","value":"me@example.org"},
                    {"name":"Date","value":"Tue, 1 Dec 2026 10:00:00 +0000"},
                    {"name":"Message-ID","value":"<2@example.org>"}]}},
                {"labelIds":["DRAFT"],"payload":{"headers":[
                    {"name":"To","value":"stranger@example.org"}]}}
            ]}),
        )),
        other => takes_all(other),
    });
    let to = |to: &'static str| Source::File {
        from: "me@example.org",
        name: None,
        to,
        cc: None,
        subject: "Re: Plan",
        body: "Yes".into(),
        thread: Some("t1"),
    };
    // Named only in a draft, or the owner: neither took part.
    for wrong in ["stranger@example.org", "team@example.org", "me@example.org"] {
        let (stopped, said) = why(w.send(&to(wrong), &yes));
        assert_eq!(stopped, Stopped::NotSent);
        assert!(
            said.contains("jane@example.org") && said.contains("--handover"),
            "{said}"
        );
    }
    assert_eq!(w.posts(), 0);
    let read = |page: &Page| {
        let preview = whole(page);
        let line = "In reply to: Jane <jane@example.org>, Tue, 1 Dec 2026 10:00:00 +0000\n";
        assert!(preview.contains(line), "{preview}");
        Ok(Answer::Approved.into())
    };
    w.send(&to("jane@example.org"), &read).unwrap();
    w.handover = true;
    w.send(&to("stranger@example.org"), &yes).unwrap();
}

#[test]
fn an_account_without_an_email_cannot_send() {
    let mut w = world(takes_all);
    w.acct.email = None;
    let (stopped, said) = why(w.send(&letter("Hello"), &yes));
    assert_eq!(stopped, Stopped::NotSent);
    assert!(said.contains("email = \"me@example.org\""), "{said}");
    assert_eq!(w.posts(), 0);
    let draft = w.desk(&yes).handle(&letter("Hello"), false).unwrap();
    assert_eq!(draft.mailbox, "me@example.org");
}

#[test]
fn a_silent_gmail_is_given_up_before_the_window() {
    let w = world(|what| {
        if what == "GET settings/sendAs" {
            std::thread::sleep(Duration::from_secs(60));
        }
        NOT_HERE
    });
    let start = std::time::Instant::now();
    let (stopped, said) = why(w.send(&letter("Hello"), &yes));
    assert_eq!(stopped, Stopped::NotSent);
    assert!(said.starts_with("Nothing was sent"), "{said}");
    assert!(start.elapsed() < READING * 3);
}

#[test]
fn a_gmail_that_keeps_refusing_the_reads_is_quoted() {
    let w = world(|what| match what {
        "GET settings/sendAs" => Some((503, json!({"error":"backendError"}))),
        _ => NOT_HERE,
    });
    let (stopped, said) = why(w.send(&letter("Hello"), &yes));
    assert_eq!(stopped, Stopped::NotSent);
    assert!(
        said.contains("HTTP 503") && said.contains("backendError"),
        "{said}"
    );
}

#[test]
fn a_sent_letter_is_queued_for_the_index() {
    let d = tempfile::tempdir().unwrap();
    let db = d.path().join("mail.db");
    queue_sent(&db, "work", "m1").unwrap();
    assert!(!db.exists(), "sending does not start an index");
    drop(crate::store::Store::open(&db).unwrap());
    queue_sent(&db, "work", "m1").unwrap();
    let store = crate::store::Store::open(&db).unwrap();
    let queued: String = store
        .db
        .query_row("SELECT id FROM pending WHERE account = 'work'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(queued, "m1");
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
    let thread =
        json!({"messages":[{"payload":{"headers":[{"name":"Subject","value":"Quarterly plan"}]}}]});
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
    assert!(
        headers("References", pair).contains(
            "References: <a@example.org>\r\n <b@example.org>\r\n <parent@example.org>\r\n"
        )
    );
    assert!(
        headers("In-Reply-To", "<a@example.org>")
            .contains("References: <a@example.org>\r\n <parent@example.org>\r\n")
    );
    for multiple in [pair, "<a@example.org> <b@example.org>"] {
        assert!(headers("In-Reply-To", multiple).contains("References: <parent@example.org>\r\n"));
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
