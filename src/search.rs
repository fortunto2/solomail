//! A search the way Gmail's box reads it: free words plus `from:`, `to:`,
//! `label:`, `in:`, `is:`, `has:attachment`, `after:`/`before:` (YYYY-MM-DD),
//! `newer_than:`/`older_than:` (7d, 2m, 1y), `account:`. Words go to FTS5 (BM25
//! over stems, every word first, any word when that finds nothing); operators
//! become SQL filters. Operators alone list the newest messages that pass.
//! A leading `-` negates a word or an operator, as in Gmail: `-from:noreply`,
//! `-in:inbox`, `-newsletter`.

use anyhow::{Context, Result};
use rusqlite::{Connection, types::Value as Sql};
use serde_json::Value;

use super::store::search_rows;
use crate::text::{all_terms, match_expression};

#[derive(Debug, Default)]
pub struct Query {
    pub words: Vec<String>,
    filters: String,
    args: Vec<Sql>,
    /// The token being parsed had a leading `-`.
    neg: bool,
}

/// Words, with `op:"two words"` and `"a phrase"` kept as one token.
fn tokens(q: &str) -> Vec<String> {
    let mut out = Vec::new();
    let (mut cur, mut quoted) = (String::new(), false);
    for c in q.chars() {
        match c {
            '"' => quoted = !quoted,
            c if c.is_whitespace() && !quoted => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// `YYYY-MM-DD` or `YYYY/MM/DD`, local midnight, as epoch ms.
fn day_ms(s: &str) -> Result<i64> {
    let d = chrono::NaiveDate::parse_from_str(&s.replace('/', "-"), "%Y-%m-%d")
        .map_err(|_| anyhow::anyhow!("not a date (YYYY-MM-DD): {s}"))?;
    let t = d.and_hms_opt(0, 0, 0).expect("midnight exists");
    Ok(t.and_local_timezone(chrono::Local)
        .earliest()
        .map_or_else(|| t.and_utc().timestamp_millis(), |l| l.timestamp_millis()))
}

/// `7d`, `2w`, `3m`, `1y` back from now, as epoch ms.
fn ago_ms(s: &str, now_ms: i64) -> Result<i64> {
    let day = 86_400_000;
    let (digits, unit_ms) = match s.char_indices().last() {
        Some((i, 'd')) => (&s[..i], day),
        Some((i, 'w')) => (&s[..i], 7 * day),
        Some((i, 'm')) => (&s[..i], 30 * day),
        Some((i, 'y')) => (&s[..i], 365 * day),
        _ => ("", 0),
    };
    // u32: a negative count would reach into the future
    digits
        .parse::<u32>()
        .ok()
        .and_then(|n| i64::from(n).checked_mul(unit_ms))
        .and_then(|back| now_ms.checked_sub(back))
        .with_context(|| format!("not a period (7d, 2w, 3m, 1y): {s}"))
}

impl Query {
    pub fn parse(q: &str, account: Option<&str>, now_ms: i64) -> Result<Self> {
        let mut out = Self::default();
        if let Some(a) = account {
            out.filter(" AND m.account = ?", [a.to_string().into()]);
        }
        for t in tokens(q) {
            let (neg, t) = match t.strip_prefix('-') {
                Some(rest) if !rest.is_empty() => (true, rest.to_string()),
                _ => (false, t),
            };
            out.neg = neg;
            let Some((op, v)) = t.split_once(':').filter(|(op, v)| {
                !v.is_empty() && op.chars().all(|c| c.is_ascii_alphabetic() || c == '_')
            }) else {
                out.word(t);
                continue;
            };
            let like = format!("%{}%", v.to_lowercase());
            match op.to_lowercase().as_str() {
                "from" => out.filter(
                    " AND EXISTS (SELECT 1 FROM addrs a WHERE a.msg = m.rowid AND a.role = 'from' \
                     AND (lower(a.email) LIKE ? OR lower(a.name) LIKE ?))",
                    [like.clone().into(), like.into()],
                ),
                "to" | "cc" => out.filter(
                    " AND EXISTS (SELECT 1 FROM addrs a WHERE a.msg = m.rowid AND a.role IN ('to', 'cc') \
                     AND (lower(a.email) LIKE ? OR lower(a.name) LIKE ?))",
                    [like.clone().into(), like.into()],
                ),
                "label" | "in" | "is" => out.label(v),
                "has" if v.eq_ignore_ascii_case("attachment") => {
                    out.filter(" AND m.attachments != ''", []);
                }
                "after" | "since" => out.filter(" AND m.date_ms >= ?", [day_ms(v)?.into()]),
                "before" | "until" => out.filter(" AND m.date_ms < ?", [day_ms(v)?.into()]),
                "newer_than" => out.filter(" AND m.date_ms >= ?", [ago_ms(v, now_ms)?.into()]),
                "older_than" => out.filter(" AND m.date_ms < ?", [ago_ms(v, now_ms)?.into()]),
                "account" => out.filter(" AND m.account = ?", [v.to_string().into()]),
                "thread" => out.filter(" AND m.thread_id = ?", [v.to_string().into()]),
                // Not an operator we know (a URL, "Re:"): a word.
                _ => out.word(t),
            }
        }
        Ok(out)
    }

    /// One condition, `sql` starting with " AND "; negated when the token was.
    fn filter<const N: usize>(&mut self, sql: &str, args: [Sql; N]) {
        let cond = sql.strip_prefix(" AND ").unwrap_or(sql);
        let not = if self.neg { "NOT " } else { "" };
        self.filters.push_str(&format!(" AND {not}({cond})"));
        self.args.extend(args);
    }

    /// A free word; a negated one excludes the messages that contain it (FTS5
    /// has no NOT on its own, so it is a filter, not part of the MATCH).
    fn word(&mut self, t: String) {
        if !self.neg {
            self.words.push(t);
            return;
        }
        let expr = all_terms(&t);
        if !expr.is_empty() {
            self.filter(
                " AND m.rowid IN (SELECT rowid FROM fts WHERE fts MATCH ?)",
                [expr.into()],
            );
        }
    }

    /// `label:Clients`, `in:inbox`, `is:unread`: a system label by id, a user label
    /// by name or id, any case. `in:anywhere` is no filter.
    fn label(&mut self, v: &str) {
        let mut up = v.to_uppercase();
        if up == "ANYWHERE" || up == "ALL" {
            return;
        }
        // Gmail's operator names where they differ from its label ids
        if let Some(id) = match up.as_str() {
            "DRAFTS" => Some("DRAFT"),
            "CHATS" => Some("CHAT"),
            _ => None,
        } {
            up = id.to_string();
        }
        self.filter(
            " AND (m.labels LIKE ? OR EXISTS (SELECT 1 FROM labels l WHERE l.account = m.account \
             AND lower(l.name) = ? AND m.labels LIKE '% ' || l.id || ' %'))",
            [format!("% {up} %").into(), v.to_lowercase().into()],
        );
    }

    pub fn run(&self, db: &Connection, n: usize) -> Result<Vec<Value>> {
        let text = self.words.join(" ");
        let strict = all_terms(&text);
        if strict.is_empty() {
            return search_rows(db, None, &self.filters, &self.args, n);
        }
        let hits = search_rows(db, Some(&strict), &self.filters, &self.args, n)?;
        let loose = match_expression(&text);
        if !hits.is_empty() || loose == strict {
            return Ok(hits);
        }
        search_rows(db, Some(&loose), &self.filters, &self.args, n)
    }
}
