//! A Mailroom instance (self-hosted, Resend-compatible: github.com/RVP97/mailroom) as a
//! read-only account: the mail its receiving domains got, from `GET /api/emails/receiving`.
//!
//! ```toml
//! [accounts.mailroom]
//! mailroom = "https://mail.example.com"   # the instance; its API key comes from the keystore
//! ```
//!
//! The key is read from stdin once: `pbpaste | solomail login --account mailroom`. Only the
//! received side is indexed: what Mailroom sends is the product's own transactional mail and
//! newsletters, which would bury the people who wrote in. Spam verdicts are left out, as Gmail's
//! SPAM label is. Nothing is ever written back: archive, trash and unsubscribe refuse the account.

use std::collections::HashSet;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use rusqlite::{TransactionBehavior, params};
use serde_json::Value;

use crate::imap::short_hash;
use crate::parse::{Addr, BODY_CAP, Message, clip, html_entities, html_to_text, own_text};
use crate::store::{self, State, Store};
use crate::sync::Report;

pub const KEYCHAIN_SERVICE: &str = "solomail-mailroom";
const PAGE: usize = 100;
/// Tries per request, the wait doubling between them.
const TRIES: u32 = 3;

/// The instance has no such row (404): deleted since it was listed.
#[derive(Debug)]
pub struct Gone(pub String);

impl std::fmt::Display for Gone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "GET {}: HTTP 404", self.0)
    }
}

impl std::error::Error for Gone {}

pub fn key(account: &str) -> Result<Option<String>> {
    crate::keystore::backend()?.get(KEYCHAIN_SERVICE, Some(account))
}

pub fn set_key(account: &str, key: &str) -> Result<()> {
    crate::keystore::backend()?.set(
        KEYCHAIN_SERVICE,
        account,
        &format!("solomail mailroom {account}"),
        key,
    )
}

/// What a sync needs from the instance; the tests give a fake one.
pub trait Inbound {
    /// One page of received mail, newest first, after the row `after`; and whether more follow.
    fn page(&mut self, after: Option<&str>) -> Result<(Vec<Value>, bool)>;
    /// One received email whole (its `text` and `html`); the error is `Gone` on a 404.
    fn one(&mut self, id: &str) -> Result<Value>;
}

pub struct Api {
    base: String,
    key: String,
    agent: ureq::Agent,
}

impl Api {
    pub fn connect(account: &str, base: &str) -> Result<Self> {
        let key = key(account)?.with_context(|| {
            format!("no API key for {account}: `pbpaste | solomail login --account {account}`")
        })?;
        let agent = crate::google::http(60);
        Ok(Self {
            base: base.trim_end_matches('/').to_string(),
            key: key.trim().to_string(),
            agent,
        })
    }

    /// A GET, tried again after a dropped connection, a 429 or a 5xx, as the Gmail side does.
    fn get(&self, path: &str, query: &[(&str, &str)]) -> Result<Value> {
        let mut wait = Duration::from_millis(500);
        for _ in 1..TRIES {
            match self.get_once(path, query)? {
                Ok(v) => return Ok(v),
                Err(_) => std::thread::sleep(wait),
            }
            wait *= 2;
        }
        self.get_once(path, query)?
    }

    /// The inner error is one worth another try.
    fn get_once(&self, path: &str, query: &[(&str, &str)]) -> Result<Result<Value>> {
        let mut req = self
            .agent
            .get(format!("{}/api{path}", self.base))
            .header("Authorization", format!("Bearer {}", self.key))
            .header("User-Agent", "solomail");
        for (k, v) in query {
            req = req.query(*k, *v);
        }
        let mut r = match req.call() {
            Ok(r) => r,
            Err(e) => return Ok(Err(e).with_context(|| format!("GET {path}"))),
        };
        let status = r.status().as_u16();
        if status == 404 {
            return Err(Gone(path.to_string()).into());
        }
        let body = r.body_mut().read_json::<Value>();
        if status == 200 {
            // cut off on the way, or not an answer at all: never an empty letter
            return Ok(body.with_context(|| format!("GET {path}: unreadable answer")));
        }
        let body = body.unwrap_or(Value::Null);
        let e = anyhow!(
            "GET {path}: HTTP {status} {}",
            body["message"].as_str().unwrap_or("")
        );
        if status == 429 || status >= 500 {
            return Ok(Err(e));
        }
        Err(e)
    }
}

impl Inbound for Api {
    fn page(&mut self, after: Option<&str>) -> Result<(Vec<Value>, bool)> {
        let limit = PAGE.to_string();
        let mut q = vec![("limit", limit.as_str())];
        if let Some(a) = after {
            q.push(("after", a));
        }
        let v = self.get("/emails/receiving", &q)?;
        // An answer without its rows is not an empty box: the listing would end there for good.
        let rows = v["data"].as_array().cloned();
        let rows = rows.context("GET /emails/receiving: no list of emails in the answer")?;
        let more = match v.get("has_more") {
            None => false,
            Some(more) => more
                .as_bool()
                .context("GET /emails/receiving: has_more is neither true nor false")?,
        };
        Ok((rows, more))
    }

    fn one(&mut self, id: &str) -> Result<Value> {
        self.get(&format!("/emails/receiving/{id}"), &[])
    }
}

fn addrs(v: &Value) -> Vec<Addr> {
    match v {
        Value::Array(a) => a
            .iter()
            .filter_map(|x| x.as_str().and_then(crate::parse::one_address))
            .collect(),
        Value::String(s) => crate::parse::one_address(s).into_iter().collect(),
        _ => Vec::new(),
    }
}

/// The index id of a Mailroom row: stable, and never equal to another account's.
pub fn message_id(account: &str, row_id: &str) -> String {
    short_hash(&[account, "mailroom", row_id])
}

/// A received email (the whole one, from `one`) as an index row. The thread is the root of
/// In-Reply-To, else the email's own Message-ID, as the IMAP side does.
pub fn message(account: &str, v: &Value) -> Message {
    let id = message_id(account, v["id"].as_str().unwrap_or_default());
    let root = v["in_reply_to"]
        .as_str()
        .or_else(|| v["message_id"].as_str())
        .map(|r| r.trim_matches(['<', '>', ' ']).to_string());
    let thread_id = match root {
        Some(r) if !r.is_empty() => short_hash(&[account, "thread", &r]),
        _ => id.clone(),
    };
    let plain = v["text"].as_str().unwrap_or_default();
    let body = if plain.trim().is_empty() {
        html_to_text(v["html"].as_str().unwrap_or_default())
    } else {
        plain.to_string()
    };
    let subject = v["subject"].as_str().unwrap_or_default().to_string();
    let body = clip(&own_text(&body, &subject), BODY_CAP);
    let snippet: String = body.split_whitespace().collect::<Vec<_>>().join(" ");
    let date_ms = v["created_at"]
        .as_str()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map_or(0, |d| d.timestamp_millis());
    Message {
        id,
        thread_id,
        history_id: 0,
        date_ms,
        labels: vec!["INBOX".to_string()],
        from: addrs(&v["from"]),
        to: addrs(&v["to"]),
        cc: addrs(&v["cc"]),
        subject,
        snippet: html_entities(&clip(&snippet, 200)),
        body,
        attachments: v["attachments"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x["filename"].as_str().or(x.as_str()).map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
        // only Gmail's own verdict is read for now
        auth: String::new(),
        list: None,
    }
}

/// New received mail into the index, newest first. The ids are listed first, until one already
/// indexed or queued (to the end when no whole listing is on record), and queued in one step;
/// then the queue is read. So a run cut off, or a letter that would not read, is finished by the
/// next one. Mail Mailroom deleted stays: the index only adds.
pub fn sync(store: &mut Store, account: &str, api: &mut dyn Inbound) -> Result<Report> {
    let known: HashSet<String> = {
        let mut st = store
            .db
            .prepare("SELECT id FROM messages WHERE account = ?")?;
        let rows = st.query_map(params![account], |r| r.get::<_, String>(0))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    let queued: Vec<String> = store
        .pending_batch(account, i64::MAX as usize)?
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    // Older versions stopped at the first known letter whatever was missing below it, so their
    // `full_done` proves nothing: a whole listing has a record of its own.
    let mark = format!("mailroom-listed:{account}");
    let listed = store
        .db
        .prepare("SELECT 1 FROM meta WHERE k = ?")?
        .exists([&mark])?;
    let full = !listed || (known.is_empty() && queued.is_empty());
    let mut report = Report {
        mode: if full { "full" } else { "incremental" },
        ..Default::default()
    };

    let waiting: HashSet<&str> = queued.iter().map(String::as_str).collect();
    let mut new: Vec<String> = Vec::new();
    let mut after: Option<String> = None;
    let mut passed: HashSet<String> = HashSet::new();
    'pages: loop {
        let (rows, more) = api.page(after.as_deref())?;
        for row in &rows {
            let Some(rid) = row["id"].as_str() else {
                continue;
            };
            if known.contains(&message_id(account, rid)) || waiting.contains(rid) {
                if full {
                    continue;
                }
                break 'pages;
            }
            if row["spam"].as_bool() != Some(true) {
                new.push(rid.to_string());
            }
        }
        match rows.last().and_then(|r| r["id"].as_str()) {
            Some(last) if more => {
                ensure!(
                    passed.insert(last.to_string()),
                    "the list of received mail comes back to {last}: it would never end"
                );
                after = Some(last.to_string());
            }
            _ => break,
        }
    }
    let tx = store
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    for rid in &new {
        store::queue(&tx, account, rid, false)?;
    }
    tx.execute("INSERT OR REPLACE INTO meta(k, v) VALUES (?, '1')", [&mark])?;
    tx.commit()?;

    // New mail first: a letter that never reads must not keep it waiting.
    let mut failed_in_a_row = 0;
    for rid in new.iter().chain(&queued) {
        let got = match api.one(rid) {
            Ok(v) => Some(v),
            Err(e) if e.is::<Gone>() => None,
            Err(e) => {
                eprintln!("{account}: reading {rid} failed, still queued: {e:#}");
                report.failed += 1;
                failed_in_a_row += 1;
                // A few bad letters, or the instance gone? It says so itself.
                if failed_in_a_row % 3 == 0 {
                    api.page(None).context("the instance stopped answering")?;
                }
                continue;
            }
        };
        failed_in_a_row = 0;
        let tx = store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(v) = got {
            store::upsert(&tx, account, &message(account, &v))?;
            report.fetched += 1;
        }
        store::unqueue(&tx, account, rid)?;
        tx.commit()?;
    }
    report.pending = store.pending_count(account)?;
    store.set_state(
        account,
        &State {
            email: String::new(),
            history_id: None,
            full_hid: None,
            full_done: true,
        },
    )?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Rows newest first, two to a page. Page `bad_page` and the letters in `bad` fail.
    #[derive(Default)]
    struct Fake {
        rows: Vec<&'static str>,
        bad_page: Option<usize>,
        bad: Vec<&'static str>,
        gone: Vec<&'static str>,
    }

    impl Inbound for Fake {
        fn page(&mut self, after: Option<&str>) -> Result<(Vec<Value>, bool)> {
            let start = after.map_or(0, |a| self.rows.iter().position(|r| *r == a).unwrap() + 1);
            if self.bad_page == Some(start / 2 + 1) {
                return Err(anyhow!("timed out"));
            }
            let rows = self.rows.iter().skip(start).take(2);
            let page = rows.map(|id| json!({"id": id})).collect();
            Ok((page, start + 2 < self.rows.len()))
        }
        fn one(&mut self, id: &str) -> Result<Value> {
            if self.gone.contains(&id) {
                return Err(Gone(id.into()).into());
            }
            if self.bad.contains(&id) {
                return Err(anyhow!("timed out"));
            }
            Ok(json!({"id": id, "from": "ann@example.com", "subject": id, "text": "hi"}))
        }
    }

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(&dir.path().join("mail.db")).unwrap();
        (dir, s)
    }

    fn subjects(s: &Store) -> Vec<String> {
        let mut st =
            s.db.prepare("SELECT subject FROM messages ORDER BY subject")
                .unwrap();
        let rows = st.query_map([], |r| r.get(0)).unwrap();
        rows.collect::<rusqlite::Result<_>>().unwrap()
    }

    #[test]
    fn a_first_import_cut_off_is_finished_by_the_next_run() {
        let (_d, mut s) = store();
        let mut api = Fake {
            rows: vec!["r5", "r4", "r3", "r2", "r1"],
            bad_page: Some(2),
            ..Default::default()
        };
        assert!(sync(&mut s, "mr", &mut api).is_err());
        api.bad_page = None;
        let r = sync(&mut s, "mr", &mut api).unwrap();
        assert_eq!((r.mode, r.pending), ("full", 0));
        assert_eq!(subjects(&s), ["r1", "r2", "r3", "r4", "r5"]);
    }

    #[test]
    fn an_incremental_run_cut_off_leaves_no_gap() {
        let (_d, mut s) = store();
        let mut api = Fake {
            rows: vec!["r1"],
            ..Default::default()
        };
        sync(&mut s, "mr", &mut api).unwrap();
        api.rows = vec!["r5", "r4", "r3", "r2", "r1"];
        api.bad_page = Some(2);
        assert!(sync(&mut s, "mr", &mut api).is_err());
        api.bad_page = None;
        let r = sync(&mut s, "mr", &mut api).unwrap();
        assert_eq!(r.mode, "incremental");
        assert_eq!(subjects(&s), ["r1", "r2", "r3", "r4", "r5"]);
    }

    #[test]
    fn an_outlook_forward_is_kept_and_an_outlook_reply_says_it_was_cut() {
        let text = "See below.\n\nFrom: Bob <bob@y.com>\nSent: Monday\nTo: Ann\nSubject: price\n\nThe price is 5000 EUR.";
        let read = |subject: &str| {
            message("mr", &json!({"id": "f", "subject": subject, "text": text})).body
        };
        assert!(read("FW: price").ends_with("The price is 5000 EUR."));
        assert_eq!(read("RE: price"), "See below.\n\n[>…]");
    }

    #[test]
    fn a_letter_that_would_not_read_is_read_by_the_next_run() {
        let (_d, mut s) = store();
        let mut api = Fake {
            rows: vec!["r4", "r3", "r2", "r1"],
            bad: vec!["r3"],
            gone: vec!["r2"],
            ..Default::default()
        };
        let r = sync(&mut s, "mr", &mut api).unwrap();
        assert_eq!((r.fetched, r.failed, r.pending), (2, 1, 1));
        api.bad.clear();
        let r = sync(&mut s, "mr", &mut api).unwrap();
        assert_eq!((r.mode, r.fetched, r.pending), ("incremental", 1, 0));
        assert_eq!(subjects(&s), ["r1", "r3", "r4"], "r2 was deleted there");
    }

    #[test]
    fn a_box_an_older_version_left_with_a_gap_gets_one_full_pass() {
        let (_d, mut s) = store();
        // What it left: the newest letter indexed, the import marked done, r2 and r1 missing.
        store::upsert(
            &s.db,
            "mr",
            &message("mr", &json!({"id": "r3", "subject": "r3"})),
        )
        .unwrap();
        s.set_state(
            "mr",
            &State {
                full_done: true,
                ..Default::default()
            },
        )
        .unwrap();
        let mut api = Fake {
            rows: vec!["r3", "r2", "r1"],
            ..Default::default()
        };
        assert_eq!(sync(&mut s, "mr", &mut api).unwrap().mode, "full");
        assert_eq!(subjects(&s), ["r1", "r2", "r3"]);
        assert_eq!(sync(&mut s, "mr", &mut api).unwrap().mode, "incremental");
    }

    #[test]
    fn an_instance_that_stops_answering_ends_the_run_with_the_queue_kept() {
        let (_d, mut s) = store();
        let mut api = Dies(Fake {
            rows: vec!["r5", "r4", "r3", "r2", "r1"],
            bad: vec!["r5", "r4", "r3", "r2", "r1"],
            ..Default::default()
        });
        let e = sync(&mut s, "mr", &mut api).unwrap_err();
        assert!(format!("{e:#}").contains("stopped answering"), "{e:#}");
        assert_eq!(s.pending_count("mr").unwrap(), 5);
    }

    /// Lists, then answers nothing, its first page included.
    struct Dies(Fake);

    impl Inbound for Dies {
        fn page(&mut self, after: Option<&str>) -> Result<(Vec<Value>, bool)> {
            self.0.page(after)
        }
        fn one(&mut self, id: &str) -> Result<Value> {
            self.0.bad_page = Some(1);
            self.0.one(id)
        }
    }

    /// An instance that knows no `after`: its first page, and more to come. Gives up in the end,
    /// so that a listing without an end fails the test instead of hanging it.
    struct Rounds(usize);

    impl Inbound for Rounds {
        fn page(&mut self, _: Option<&str>) -> Result<(Vec<Value>, bool)> {
            self.0 += 1;
            Ok((vec![json!({"id": "r2"}), json!({"id": "r1"})], self.0 < 9))
        }
        fn one(&mut self, id: &str) -> Result<Value> {
            Ok(json!({"id": id}))
        }
    }

    #[test]
    fn a_listing_that_comes_back_to_its_start_ends_the_run() {
        let (_d, mut s) = store();
        let mut api = Rounds(0);
        let e = sync(&mut s, "mr", &mut api).unwrap_err();
        assert!(e.to_string().contains("comes back to r1"), "{e:#}");
        assert_eq!((api.0, s.pending_count("mr").unwrap()), (2, 0));
    }

    #[test]
    fn a_request_is_tried_again_after_a_5xx_and_not_after_a_404() {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let base = format!("http://{}", server.server_addr().to_ip().unwrap());
        let served = std::thread::spawn(move || {
            for (status, body) in [
                (503, ""),
                (200, "{\"id\": \"r1\"}"),
                (404, "{}"),
                (200, "{\"data\": []}"),
                (200, "{}"),
                (200, "{\"data\": [], \"has_more\": \"true\"}"),
                (200, "{\"data\": [], \"has_more\": null}"),
            ] {
                let r = tiny_http::Response::from_string(body).with_status_code(status);
                server.recv().unwrap().respond(r).unwrap();
            }
        });
        let mut api = Api {
            base,
            key: "k".into(),
            agent: crate::google::http(10),
        };
        assert_eq!(api.one("r1").unwrap()["id"], "r1");
        assert!(api.one("r2").unwrap_err().is::<Gone>());
        assert_eq!(api.page(None).unwrap(), (vec![], false));
        assert!(api.page(None).is_err(), "no rows is not an empty box");
        assert!(api.page(None).is_err(), "this may not be the last page");
        assert!(api.page(None).is_err(), "nor may this");
        served.join().unwrap();
    }
}
