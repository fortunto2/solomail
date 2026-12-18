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

use anyhow::{Context, Result, bail};
use rusqlite::params;
use serde_json::Value;

use crate::imap::short_hash;
use crate::parse::{Addr, BODY_CAP, Message, clip, html_entities, html_to_text, strip_quoted};
use crate::store::{self, State, Store};
use crate::sync::Report;

pub const KEYCHAIN_SERVICE: &str = "solomail-mailroom";
const PAGE: usize = 100;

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
    /// One received email whole (its `text` and `html`).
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
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(60)))
            .http_status_as_error(false)
            .build()
            .into();
        Ok(Self {
            base: base.trim_end_matches('/').to_string(),
            key: key.trim().to_string(),
            agent,
        })
    }

    fn get(&self, path: &str, query: &[(&str, &str)]) -> Result<Value> {
        let mut req = self
            .agent
            .get(format!("{}/api{path}", self.base))
            .header("Authorization", format!("Bearer {}", self.key))
            .header("User-Agent", "solomail");
        for (k, v) in query {
            req = req.query(*k, *v);
        }
        let mut r = req.call().with_context(|| format!("GET {path}"))?;
        let status = r.status().as_u16();
        let body: Value = r.body_mut().read_json().unwrap_or(Value::Null);
        if status != 200 {
            bail!(
                "GET {path}: HTTP {status} {}",
                body["message"].as_str().unwrap_or("")
            );
        }
        Ok(body)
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
        let rows = v["data"].as_array().cloned().unwrap_or_default();
        Ok((rows, v["has_more"].as_bool().unwrap_or(false)))
    }

    fn one(&mut self, id: &str) -> Result<Value> {
        self.get(&format!("/emails/receiving/{id}"), &[])
    }
}

/// `Name <a@b.c>` or a bare address, as the index keeps it.
pub fn addr(s: &str) -> Option<Addr> {
    let s = s.trim();
    let (name, email) = match (s.rfind('<'), s.rfind('>')) {
        (Some(l), Some(r)) if l < r => (s[..l].trim().trim_matches('"'), &s[l + 1..r]),
        _ => ("", s),
    };
    let email = email.trim().to_lowercase();
    email.contains('@').then(|| Addr {
        name: name.to_string(),
        email,
    })
}

fn addrs(v: &Value) -> Vec<Addr> {
    match v {
        Value::Array(a) => a.iter().filter_map(|x| x.as_str().and_then(addr)).collect(),
        Value::String(s) => addr(s).into_iter().collect(),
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
    let body = clip(&strip_quoted(&body), BODY_CAP);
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
        subject: v["subject"].as_str().unwrap_or_default().to_string(),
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
    }
}

/// New received mail into the index, newest first, until a page reaches mail already there
/// (the first run reads everything). Mail Mailroom deleted stays: the index only adds.
pub fn sync(store: &mut Store, account: &str, api: &mut dyn Inbound) -> Result<Report> {
    let known: HashSet<String> = {
        let mut st = store
            .db
            .prepare("SELECT id FROM messages WHERE account = ?")?;
        let rows = st.query_map(params![account], |r| r.get::<_, String>(0))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    let mut report = Report {
        mode: if known.is_empty() {
            "full"
        } else {
            "incremental"
        },
        fetched: 0,
        relabeled: 0,
        deleted: 0,
        failed: 0,
        pending: 0,
        history_id: None,
    };
    let mut after: Option<String> = None;
    'pages: loop {
        let (rows, more) = api.page(after.as_deref())?;
        for row in &rows {
            let Some(rid) = row["id"].as_str() else {
                continue;
            };
            if known.contains(&message_id(account, rid)) {
                break 'pages;
            }
            if row["spam"].as_bool() == Some(true) {
                continue;
            }
            match api.one(rid) {
                Ok(full) => {
                    store::upsert(&store.db, account, &message(account, &full))?;
                    report.fetched += 1;
                }
                Err(e) => {
                    eprintln!("{account}: reading {rid} failed: {e:#}");
                    report.failed += 1;
                }
            }
        }
        match rows.last().and_then(|r| r["id"].as_str()) {
            Some(last) if more => after = Some(last.to_string()),
            _ => break,
        }
    }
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
