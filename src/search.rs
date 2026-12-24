//! A search the way Gmail's box reads it: free words plus `from:`, `to:`,
//! `label:`, `in:`, `is:`, `has:attachment`, `after:`/`before:` (YYYY-MM-DD),
//! `newer_than:`/`older_than:` (7d, 2m, 1y), `account:`. Words go to FTS5 (BM25
//! over stems, every word first, any word when that finds nothing); operators
//! become SQL filters. Operators alone list the newest messages that pass.
//! `from:`/`to:` take a whole address, a domain with its subdomains (`x.com` is not
//! `fedex.com`), the part before the @, whole words of a name, or `me`.
//! A leading `-` negates a word or an operator, as in Gmail: `-from:noreply`,
//! `-in:inbox`, `-newsletter`.
//!
//! A search forgives: an operator nobody knows is a word, a label nobody has finds
//! nothing. A query that archives or trashes what it finds must not (`parse_strict`):
//! there each of those would drop a condition and take other mail.

use std::collections::HashSet;

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, types::Value as Sql};
use serde_json::Value;

use super::store::search_rows;
use crate::text::{all_terms, folded, has_words, match_expression};

/// What one `?` of the filters binds. Names are compared here and not in SQL, which
/// folds the case of ASCII letters only: those are looked up when the query runs.
#[derive(Debug)]
enum Arg {
    Value(Sql),
    /// The messages with this person in one of the roles, as a JSON list of rowids.
    People(&'static [&'static str], String),
    /// The user labels with this name, as a JSON list of rowids.
    Labels(String),
    Account(String),
}

impl From<String> for Arg {
    fn from(s: String) -> Self {
        Self::Value(s.into())
    }
}

impl From<i64> for Arg {
    fn from(n: i64) -> Self {
        Self::Value(n.into())
    }
}

#[derive(Debug, Default)]
pub struct Query {
    pub words: Vec<String>,
    filters: String,
    args: Vec<Arg>,
    /// The token being parsed had a leading `-`.
    neg: bool,
    /// Refuse what a search forgives (`parse_strict`).
    strict: bool,
    /// The one mailbox the query is limited to, if it is.
    account: Option<String>,
}

/// Labels Gmail gives every mailbox, whether or not the index holds mail with them.
const SYSTEM_LABELS: [&str; 14] = [
    "INBOX",
    "SPAM",
    "TRASH",
    "UNREAD",
    "STARRED",
    "IMPORTANT",
    "SENT",
    "DRAFT",
    "CHAT",
    "CATEGORY_PERSONAL",
    "CATEGORY_SOCIAL",
    "CATEGORY_PROMOTIONS",
    "CATEGORY_UPDATES",
    "CATEGORY_FORUMS",
];

/// `in:drafts` as the id Gmail's API gives it: upper case, the operator's own names mapped.
fn label_id(v: &str) -> String {
    match v.to_uppercase().as_str() {
        "DRAFTS" => "DRAFT".into(),
        "CHATS" => "CHAT".into(),
        id => id.into(),
    }
}

/// The LIKE pattern (escape `\`) of a label field that holds this label.
fn label_like(v: &str) -> String {
    let id = label_id(v)
        .replace('\\', r"\\")
        .replace('%', r"\%")
        .replace('_', r"\_");
    format!("% {id} %")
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
        Self::default().read(q, account, now_ms)
    }

    /// The query of a bulk action: every condition has to be understood and to bind. An
    /// unknown operator, an operator without a value, a group or `OR`, an open quote, a
    /// malformed address, a label or account the index does not know and a query with no
    /// condition at all are errors, and `run` never falls back to any of the words.
    pub fn parse_strict(q: &str, account: Option<&str>, now_ms: i64) -> Result<Self> {
        let strict = Self {
            strict: true,
            ..Self::default()
        };
        strict.read(q, account, now_ms)
    }

    fn read(mut self, q: &str, account: Option<&str>, now_ms: i64) -> Result<Self> {
        if let Some(a) = account {
            self.account = Some(a.to_string());
            self.filter(" AND m.account = ?", [a.to_string().into()]);
        }
        if self.strict && !q.matches('"').count().is_multiple_of(2) {
            bail!("a quote is not closed: {q}");
        }
        let no_filters = self.filters.len();
        for t in tokens(q) {
            self.token(t, now_ms)?;
        }
        if self.strict
            && self.filters.len() == no_filters
            && all_terms(&self.words.join(" ")).is_empty()
        {
            bail!("the query has no condition, it would take every message: {q:?}");
        }
        Ok(self)
    }

    /// One word or operator of the query.
    fn token(&mut self, t: String, now_ms: i64) -> Result<()> {
        let (neg, t) = match t.strip_prefix('-') {
            Some(rest) if !rest.is_empty() => (true, rest.to_string()),
            _ => (false, t),
        };
        self.neg = neg;
        if self.strict && matches!(t.as_str(), "-" | "OR" | "AND" | "NOT") {
            bail!(
                "`{t}` on its own is not supported: conditions add up, `-` goes right before one"
            );
        }
        let Some((op, v)) = t
            .split_once(':')
            .filter(|(op, _)| op.chars().all(|c| c.is_ascii_alphabetic() || c == '_'))
        else {
            self.no_group(&t)?;
            return self.word(t);
        };
        self.no_group(v)?;
        match op.to_lowercase().as_str() {
            _ if v.is_empty() && self.strict => {
                bail!("nothing after `{t}`: write the value right after the colon")
            }
            _ if v.is_empty() => self.word(t)?,
            "from" => self.people(&["from"], v)?,
            "to" | "cc" => self.people(&["to", "cc"], v)?,
            "label" | "in" | "is" => self.label(v)?,
            "has" if v.eq_ignore_ascii_case("attachment") => {
                self.filter(" AND m.attachments != ''", []);
            }
            "after" | "since" => self.filter(" AND m.date_ms >= ?", [day_ms(v)?.into()]),
            "before" | "until" => self.filter(" AND m.date_ms < ?", [day_ms(v)?.into()]),
            "newer_than" => self.filter(" AND m.date_ms >= ?", [ago_ms(v, now_ms)?.into()]),
            "older_than" => self.filter(" AND m.date_ms < ?", [ago_ms(v, now_ms)?.into()]),
            "account" => {
                if !neg {
                    self.account = Some(v.to_string());
                }
                self.filter(" AND m.account = ?", [Arg::Account(v.to_string())]);
            }
            "thread" => self.filter(" AND m.thread_id = ?", [v.to_string().into()]),
            _ if self.strict => bail!("not an operator solomail knows: {t}"),
            // Not an operator we know (a URL, "Re:"): a word.
            _ => self.word(t)?,
        }
        Ok(())
    }

    /// `(a b)` and `{a b}` would be read as a name with a bracket in it.
    fn no_group(&self, v: &str) -> Result<()> {
        if self.strict && v.starts_with(['(', '{']) {
            bail!("groups are not supported, write each condition on its own: {v}");
        }
        Ok(())
    }

    /// One condition, `sql` starting with " AND "; negated when the token was.
    fn filter<const N: usize>(&mut self, sql: &str, args: [Arg; N]) {
        let cond = sql.strip_prefix(" AND ").unwrap_or(sql);
        let not = if self.neg { "NOT " } else { "" };
        self.filters.push_str(&format!(" AND {not}({cond})"));
        self.args.extend(args);
    }

    /// A free word; a negated one excludes the messages that contain it (FTS5
    /// has no NOT on its own, so it is a filter, not part of the MATCH).
    fn word(&mut self, t: String) -> Result<()> {
        if !self.neg {
            self.words.push(t);
            return Ok(());
        }
        let expr = all_terms(&t);
        if !expr.is_empty() {
            self.filter(
                " AND m.rowid IN (SELECT rowid FROM fts WHERE fts MATCH ?)",
                [expr.into()],
            );
        } else if self.strict {
            bail!("no word to exclude in -{t}");
        }
        Ok(())
    }

    /// `from:jane`, `to:acme.com`, `from:me` (see `is_person`), any case.
    fn people(&mut self, roles: &'static [&'static str], who: &str) -> Result<()> {
        let several =
            !who.contains(char::is_whitespace) && who.contains(['*', ',', ';', '<', '>', '(', ')']);
        let cut = is_address(who) && !who.ends_with(char::is_alphanumeric);
        if self.strict && (several || cut || !who.contains(char::is_alphanumeric)) {
            bail!("not one address, domain or name: {who}");
        }
        self.filter(
            " AND m.rowid IN (SELECT value FROM json_each(?))",
            [Arg::People(roles, folded(who))],
        );
        Ok(())
    }

    /// `label:Clients`, `in:inbox`, `is:unread`: a system label by id, a user label
    /// by name or id, any case. `in:anywhere` is no filter.
    fn label(&mut self, v: &str) -> Result<()> {
        if ["ANYWHERE", "ALL"].contains(&v.to_uppercase().as_str()) {
            if self.strict && self.neg {
                bail!("nothing is outside in:{v}");
            }
            return Ok(());
        }
        self.filter(
            " AND (m.labels LIKE ? ESCAPE '\\' OR EXISTS (SELECT 1 FROM labels l WHERE l.account = m.account \
             AND l.rowid IN (SELECT value FROM json_each(?)) AND m.labels LIKE '% ' || l.id || ' %'))",
            [label_like(v).into(), Arg::Labels(v.to_string())],
        );
        Ok(())
    }

    /// Strict only: every name in the query is one the index knows, so a mistyped
    /// `-label:` or `-account:` is an error and not a guard that excludes nothing.
    fn check_names(&self, db: &Connection) -> Result<()> {
        for a in &self.args {
            match a {
                Arg::Labels(v) if !self.knows_label(db, v)? => bail!("no such label: {v}"),
                Arg::Account(v) if !exists(db, "account = ?1", [v])? => {
                    bail!("no mail of an account {v}")
                }
                Arg::People(_, who) if who == "me" && own_addresses(db)?.is_empty() => {
                    bail!("your own addresses are not known yet: write the address, not `me`")
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// A system label, a user label of the accounts searched, or one on a message there
    /// (an IMAP folder is only that).
    fn knows_label(&self, db: &Connection, v: &str) -> Result<bool> {
        let account = self.account.as_deref();
        Ok(SYSTEM_LABELS.contains(&label_id(v).as_str())
            || !labels_named(db, v, account)?.is_empty()
            || exists(
                db,
                r"(?1 IS NULL OR account = ?1) AND labels LIKE ?2 ESCAPE '\'",
                rusqlite::params![account, label_like(v)],
            )?)
    }

    pub fn run(&self, db: &Connection, n: usize) -> Result<Vec<Value>> {
        if self.strict {
            self.check_names(db)?;
        }
        let args: Vec<Sql> = self
            .args
            .iter()
            .map(|a| match a {
                Arg::Value(v) => Ok(v.clone()),
                Arg::People(roles, who) => messages_with(db, roles, who),
                Arg::Labels(name) => json_list(&labels_named(db, name, None)?),
                Arg::Account(name) => Ok(name.clone().into()),
            })
            .collect::<Result<_>>()?;
        let text = self.words.join(" ");
        let every = all_terms(&text);
        if every.is_empty() {
            return search_rows(db, None, &self.filters, &args, n);
        }
        let hits = search_rows(db, Some(&every), &self.filters, &args, n)?;
        let loose = match_expression(&text);
        if !hits.is_empty() || self.strict || loose == every {
            return Ok(hits);
        }
        search_rows(db, Some(&loose), &self.filters, &args, n)
    }
}

/// Whether the index holds a message that passes `cond`.
fn exists(db: &Connection, cond: &str, args: impl rusqlite::Params) -> Result<bool> {
    let sql = format!("SELECT EXISTS(SELECT 1 FROM messages WHERE {cond})");
    Ok(db.query_row(&sql, args, |r| r.get(0))?)
}

fn json_list(rowids: &[i64]) -> Result<Sql> {
    Ok(serde_json::to_string(rowids)?.into())
}

/// Whether `who` is an address or a domain, and not words of a name.
fn is_address(who: &str) -> bool {
    who.contains(['.', '@']) && !who.contains(char::is_whitespace)
}

/// Whether `who` names this address or its owner; all three folded. A domain takes its
/// subdomains, a bare word a whole word of the address or the name: a part of a word
/// never counts, so `x.com` leaves `fedex.com` alone.
fn is_person(who: &str, email: &str, name: &str) -> bool {
    if !is_address(who) {
        return has_words(email, who) || has_words(name, who);
    }
    if who.contains('@') {
        return email == who || (who.starts_with('@') && email.ends_with(who));
    }
    let (local, domain) = email.rsplit_once('@').unwrap_or((email, ""));
    local == who
        || domain == who
        || domain
            .strip_suffix(who)
            .is_some_and(|sub| sub.ends_with('.'))
}

/// The owner's own addresses, folded: the accounts', and those the graph saw mail sent from.
fn own_addresses(db: &Connection) -> Result<HashSet<String>> {
    let mut st = db.prepare(
        "SELECT email FROM own UNION SELECT email FROM accounts WHERE email IS NOT NULL",
    )?;
    let all = st.query_map([], |r| r.get::<_, String>(0))?;
    Ok(all
        .map(|e| e.map(|e| folded(&e)))
        .collect::<rusqlite::Result<_>>()?)
}

/// The messages that have `who` (folded) in one of the roles.
fn messages_with(db: &Connection, roles: &[&str], who: &str) -> Result<Sql> {
    let own = match who {
        "me" => own_addresses(db)?,
        _ => HashSet::new(),
    };
    let mut found = Vec::new();
    for role in roles {
        let mut st = db.prepare("SELECT msg, email, ifnull(name, '') FROM addrs WHERE role = ?")?;
        let mut rows = st.query([role])?;
        while let Some(r) = rows.next()? {
            let (email, name) = (folded(r.get_ref(1)?.as_str()?), r.get_ref(2)?.as_str()?);
            let hit = match who {
                "me" => own.contains(&email),
                _ => is_person(who, &email, &folded(name)),
            };
            if hit {
                found.push(r.get::<_, i64>(0)?);
            }
        }
    }
    json_list(&found)
}

/// The user labels called `name`, in one account or in any.
fn labels_named(db: &Connection, name: &str, account: Option<&str>) -> Result<Vec<i64>> {
    let name = folded(name);
    let mut st = db.prepare("SELECT rowid, name FROM labels WHERE ?1 IS NULL OR account = ?1")?;
    let mut rows = st.query([account])?;
    let mut found = Vec::new();
    while let Some(r) = rows.next()? {
        if folded(r.get_ref(1)?.as_str()?) == name {
            found.push(r.get(0)?);
        }
    }
    Ok(found)
}
