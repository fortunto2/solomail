//! google.rs against a Gmail on a local port.

use serde_json::json;

use super::*;

#[test]
fn only_a_submission_gmail_may_have_taken_is_marked() {
    let mark = |on: fn(&str, &Value) -> Option<(u16, Value)>, send: bool| {
        let (api, _) = fake::gmail(on);
        let e = api
            .submit(serde_json::json!({"raw":"x"}), send)
            .unwrap_err();
        e.is::<MaybeSubmitted>()
    };
    for send in [true, false] {
        // Gmail's no, or no request at all.
        assert!(!mark(
            |w, _| Some((if w == "POST token" { 404 } else { 429 }, Value::Null)),
            send
        ));
        assert!(!mark(
            |w, _| Some((if w == "POST token" { 400 } else { 200 }, Value::Null)),
            send
        ));
        // It left, and no answer to trust came back.
        assert!(mark(
            |w, _| (w == "POST token").then_some((404, Value::Null)),
            send
        ));
        assert!(mark(
            |w, _| Some((if w == "POST token" { 404 } else { 503 }, Value::Null)),
            send
        ));
        assert!(mark(
            |w, _| Some((if w == "POST token" { 404 } else { 200 }, Value::Null)),
            send
        ));
    }
    let (mut api, _) = fake::gmail(|_, _| Some((404, Value::Null)));
    api.ready().unwrap();
    // Nothing listens there: the request never left.
    api.api = "http://127.0.0.1:1".into();
    assert!(
        !api.submit(Value::Null, true)
            .unwrap_err()
            .is::<MaybeSubmitted>()
    );
}

#[test]
fn only_gmails_no_to_a_change_is_a_refusal() {
    use crate::act::{GmailWrite, Refused};
    let refused = |on: fn(usize) -> fake::Answer| {
        let n = std::sync::atomic::AtomicUsize::new(0);
        let (api, _) = fake::gmail(move |w, _| match w {
            "POST token" => Some((404, Value::Null)),
            _ => on(n.fetch_add(1, std::sync::atomic::Ordering::SeqCst)),
        });
        api.finish_within(Duration::from_secs(3));
        let e = api.modify(&["a".into()], &[], &["INBOX"]).unwrap_err();
        e.is::<Refused>()
    };
    assert!(refused(|_| Some((403, "insufficient".into()))));
    assert!(refused(|_| Some((400, Value::Null))));
    // No answer to trust, also when a no came after it: the first may have been taken.
    assert!(!refused(|_| None));
    assert!(!refused(|_| Some((503, Value::Null))));
    assert!(!refused(|n| Some((
        if n == 0 { 503 } else { 400 },
        Value::Null
    ))));
    // No token, so nothing was asked.
    let (api, _) = fake::gmail(|_, _| Some((400, Value::Null)));
    assert!(api.trash("a").unwrap_err().is::<Refused>());
}

#[test]
fn a_letter_gone_from_gmail_is_not_among_the_changed() {
    use crate::act::{GmailWrite, Partly};
    let ids = ["a".to_string(), "gone".to_string(), "b".to_string()];
    let (api, _) = fake::gmail(|w, _| match w {
        "POST messages/a/modify" | "POST messages/b/modify" => Some((200, Value::Null)),
        _ => Some((404, Value::Null)),
    });
    assert_eq!(api.modify(&ids, &["INBOX"], &[]).unwrap(), ["a", "b"]);
    // One batch, when Gmail takes it.
    let (api, seen) =
        fake::gmail(|w, _| Some((if w == "POST token" { 404 } else { 200 }, Value::Null)));
    assert_eq!(api.modify(&ids, &["INBOX"], &[]).unwrap(), ids);
    assert_eq!(seen.lock().unwrap().len(), 1);
    // An error names what was changed before it.
    let (api, _) = fake::gmail(|w, _| match w {
        "POST messages/a/modify" => Some((200, Value::Null)),
        "POST messages/gone/modify" => Some((400, Value::Null)),
        _ => Some((404, Value::Null)),
    });
    let e = api.modify(&ids, &["INBOX"], &[]).unwrap_err();
    assert_eq!(e.downcast_ref::<Partly>().unwrap().0, ["a"]);
}

#[test]
fn a_letter_out_of_the_trash_goes_where_it_was() {
    use crate::act::GmailWrite;
    // What Gmail says of the inbox on untrash, where the letter was, and what has to follow.
    let cases = [
        (false, Some("INBOX"), "INBOX", Some(json!(["INBOX"])), None),
        (true, Some(""), "", None, Some(json!(["INBOX"]))),
        (true, Some("INBOX"), "INBOX", None, None),
        (false, None, "", None, None),
    ];
    for (back, was, now, add, remove) in cases {
        let (api, seen) = fake::gmail(move |w, _| match w {
            "POST token" => Some((404, Value::Null)),
            "POST messages/a/untrash" if back => Some((200, json!({"labelIds": ["INBOX", "X"]}))),
            "POST messages/a/untrash" => Some((200, json!({"labelIds": ["X"]}))),
            _ => Some((200, Value::Null)),
        });
        assert_eq!(api.untrash("a", was).unwrap().as_deref(), Some(now));
        let seen = seen.lock().unwrap();
        let follow = seen.get(1).map(|(_, body)| body.clone());
        let label = |v: Option<Value>| v.unwrap_or(json!([]));
        let want = (add.is_some() || remove.is_some()).then(
            || json!({"addLabelIds": label(add), "removeLabelIds": label(remove), "ids": ["a"]}),
        );
        assert_eq!(follow, want, "{was:?}");
    }
}

#[test]
fn a_silent_server_ends_within_the_deadline() {
    let (api, _) = fake::gmail(|w, _| {
        if w != "POST token" {
            std::thread::sleep(Duration::from_secs(20));
        }
        Some((404, Value::Null))
    });
    api.finish_within(Duration::from_millis(700));
    let start = Instant::now();
    assert!(api.send_as().is_err());
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
    // A new allowance starts afresh.
    api.finish_within(Duration::from_secs(60));
    assert!(api.left().unwrap() > Duration::from_secs(50));
}

#[test]
fn out_of_time_still_says_what_gmail_answered() {
    for (status, body) in [
        (503, "backendError"),
        (429, "slow down"),
        (403, "rateLimitExceeded"),
    ] {
        let (api, _) = fake::gmail(move |w, _| match w {
            "POST token" => Some((404, Value::Null)),
            _ => Some((status, body.into())),
        });
        api.finish_within(Duration::from_millis(700));
        let said = format!("{:#}", api.send_as().unwrap_err());
        assert!(
            said.contains(&format!("HTTP {status}")) && said.contains(body),
            "{said}"
        );
    }
    // One answer, then silence until the end.
    let asked = std::sync::atomic::AtomicBool::new(false);
    let (api, seen) = fake::gmail(move |w, _| {
        if w == "POST token" {
            return Some((404, Value::Null));
        }
        if asked.swap(true, std::sync::atomic::Ordering::SeqCst) {
            std::thread::sleep(Duration::from_secs(20));
        }
        Some((503, "backendError".into()))
    });
    api.finish_within(Duration::from_secs(3));
    let said = format!("{:#}", api.send_as().unwrap_err());
    assert!(
        said.contains("HTTP 503") && said.contains("in the time allowed"),
        "{said}"
    );
    assert_eq!(seen.lock().unwrap().len(), 1, "the second got no answer");
}

#[test]
fn only_explicit_yes_delivers_the_message() {
    use crate::args::Args;
    let message = serde_json::json!({"threadId":"123","raw":"abc"});
    let args = Args::parse_send(&[]).unwrap();
    let (path, draft) = submission(message.clone(), args.on("yes"));
    assert_eq!(path, "drafts");
    assert_eq!(draft["message"], message);
    let args = Args::parse_send(&["--yes".into()]).unwrap();
    assert_eq!(
        submission(message.clone(), args.on("yes")),
        ("messages/send", message)
    );
    assert!(Args::parse_send(&["-y".into()]).is_err());
    assert!(Args::parse_send(&["--subject".into(), "--yes".into()]).is_err());
}

#[test]
fn percent_round_trip_and_redirect_params() {
    assert_eq!(pct("a b/c"), "a%20b%2Fc");
    assert_eq!(unpct("4%2F0Ab-x"), "4/0Ab-x");
    let url = "/?state=abc&code=4%2F0AQ&scope=x";
    assert_eq!(query_param(url, "code").as_deref(), Some("4/0AQ"));
    assert_eq!(query_param(url, "state").as_deref(), Some("abc"));
    assert_eq!(query_param(url, "error"), None);
}
