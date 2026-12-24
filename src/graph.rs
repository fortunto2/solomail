//! The people graph inside the index: who wrote to whom, as weighted edges.
//!
//! An edge `src → dst` counts the messages `src` sent with `dst` in To or Cc.
//! Broadcasts (more than 20 recipients) and robot senders (noreply,
//! notifications, bounces) add no edges: they would link strangers. The edges
//! live in one table, rebuilt from `addrs` whenever the index changed (a few
//! seconds for 225k messages), so every question after that is a lookup:
//!
//! - `neighbors`: whom a person corresponds with, both directions, by weight;
//! - `path`: the shortest chain of people between two people (or from you),
//!   never through your own addresses, each hop with the message that links it;
//! - `intro`: the first message a person appears in, and who else was on it.

use std::collections::{HashMap, HashSet, VecDeque};

use anyhow::{Result, bail};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};

use crate::secrets::masked_subject;
use crate::store::{Store, iso};

/// Senders that write to many people and know none of them.
const ROBOT: &str = "(f.email LIKE '%noreply%' OR f.email LIKE '%no-reply%' \
    OR f.email LIKE '%donotreply%' OR f.email LIKE '%do-not-reply%' \
    OR f.email LIKE 'notification%' OR f.email LIKE '%-notification%' \
    OR f.email LIKE 'mailer-daemon%' OR f.email LIKE '%bounce%' OR f.email LIKE 'postmaster@%')";

/// What the graph was built from; a different key means rebuild.
fn key(db: &Connection) -> Result<String> {
    Ok(db.query_row(
        "SELECT ifnull(max(rowid), 0) || ':' || count(*) || ':' || \
         (SELECT count(*) FROM addrs) FROM messages",
        [],
        |r| r.get(0),
    )?)
}

/// Rebuild the edges when the index changed since the last build. True when it did.
pub fn refresh(store: &mut Store) -> Result<bool> {
    let now = key(&store.db)?;
    let built: Option<String> = store
        .db
        .query_row("SELECT v FROM meta WHERE k = 'graph'", [], |r| r.get(0))
        .optional()?;
    if built.as_deref() == Some(now.as_str()) {
        return Ok(false);
    }
    let tx = store
        .db
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(&format!(
        "DELETE FROM edges; DELETE FROM nodes;
         WITH small AS (SELECT msg FROM addrs WHERE role IN ('to', 'cc')
                        GROUP BY msg HAVING count(*) <= 20)
         INSERT INTO edges(src, dst, n, first_ms, last_ms, last_msg)
         SELECT f.email, r.email, count(*), min(m.date_ms), max(m.date_ms), max(m.rowid)
         FROM addrs f
         JOIN small s ON s.msg = f.msg
         JOIN addrs r ON r.msg = f.msg AND r.role IN ('to', 'cc') AND r.email <> f.email
         JOIN messages m ON m.rowid = f.msg
         WHERE f.role = 'from' AND NOT {ROBOT}
         GROUP BY f.email, r.email;
         INSERT INTO nodes(email, name, weight)
         SELECT e.email, (SELECT a.name FROM addrs a WHERE a.email = e.email AND ifnull(a.name, '') <> '' GROUP BY a.name ORDER BY count(*) DESC LIMIT 1), sum(e.n)
         FROM (SELECT src AS email, n FROM edges UNION ALL SELECT dst, n FROM edges) e
         GROUP BY e.email;
         DELETE FROM own;
         INSERT OR IGNORE INTO own SELECT lower(email) FROM accounts WHERE email IS NOT NULL;
         INSERT OR IGNORE INTO own SELECT DISTINCT a.email FROM addrs a
           JOIN messages m ON m.rowid = a.msg WHERE a.role = 'from' AND m.labels LIKE '% SENT %';"
    ))?;
    tx.execute(
        "INSERT INTO meta(k, v) VALUES('graph', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
        [&now],
    )?;
    tx.commit()?;
    Ok(true)
}

pub(crate) fn own(db: &Connection) -> Result<HashSet<String>> {
    let mut st = db.prepare("SELECT email FROM own")?;
    Ok(st
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

/// A person by address, part of one, or part of a name: the best-connected match.
pub fn resolve(db: &Connection, who: &str) -> Result<(String, String)> {
    let q = who.trim().to_lowercase();
    if q.is_empty() {
        bail!("who? an address, part of one, or a name");
    }
    let found: Option<(String, Option<String>)> = db
        .query_row(
            "SELECT email, name FROM nodes WHERE email = ?1 \
             UNION ALL SELECT * FROM (SELECT email, name FROM nodes \
               WHERE email LIKE ?2 OR lower(name) LIKE ?2 ORDER BY weight DESC LIMIT 1) LIMIT 1",
            params![q, format!("%{q}%")],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match found {
        Some((email, name)) => Ok((email, name.unwrap_or_default())),
        None => bail!("nobody in the mail graph matches {who:?}"),
    }
}

fn name_of(db: &Connection, email: &str) -> Result<String> {
    Ok(db
        .query_row("SELECT name FROM nodes WHERE email = ?", [email], |r| {
            r.get::<_, Option<String>>(0)
        })
        .optional()?
        .flatten()
        .unwrap_or_default())
}

/// Whom `email` corresponds with: messages each way, first and last date.
/// Two-way contacts first, then by volume.
pub fn neighbors(db: &Connection, email: &str, n: usize) -> Result<Vec<Value>> {
    let own = own(db)?;
    let mut st = db.prepare(
        "SELECT o.other, nd.name, sum(o.sent), sum(o.got), min(o.first_ms), max(o.last_ms) \
         FROM (SELECT dst AS other, n AS sent, 0 AS got, first_ms, last_ms FROM edges WHERE src = ?1 \
               UNION ALL SELECT src, 0, n, first_ms, last_ms FROM edges WHERE dst = ?1) o \
         LEFT JOIN nodes nd ON nd.email = o.other \
         GROUP BY o.other \
         ORDER BY (sum(o.sent) > 0 AND sum(o.got) > 0) DESC, sum(o.sent) + sum(o.got) DESC \
         LIMIT ?2",
    )?;
    let out = st
        .query_map(params![email, n as i64], |r| {
            let other: String = r.get(0)?;
            Ok(json!({
                "you": own.contains(&other),
                "email": other,
                "name": r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                "wrote_to_them": r.get::<_, i64>(2)?,
                "they_wrote": r.get::<_, i64>(3)?,
                "first": iso(r.get(4)?),
                "last": iso(r.get(5)?),
            }))
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(out)
}

/// The message that links two people: the latest one either sent the other.
fn link(db: &Connection, a: &str, b: &str) -> Result<Value> {
    let msg: Option<i64> = db
        .query_row(
            "SELECT max(last_msg) FROM edges WHERE (src = ?1 AND dst = ?2) OR (src = ?2 AND dst = ?1)",
            params![a, b],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    let Some(rowid) = msg else {
        return Ok(Value::Null);
    };
    let n: i64 = db.query_row(
        "SELECT ifnull(sum(n), 0) FROM edges WHERE (src = ?1 AND dst = ?2) OR (src = ?2 AND dst = ?1)",
        params![a, b],
        |r| r.get(0),
    )?;
    Ok(db.query_row(
        "SELECT account, id, date_ms, subject FROM messages WHERE rowid = ?",
        [rowid],
        |r| {
            let (account, id): (String, String) = (r.get(0)?, r.get(1)?);
            let (date, subject): (i64, String) = (r.get(2)?, r.get(3)?);
            let subject = masked_subject(db, &account, &id, &subject, date)?;
            Ok(json!({"messages": n, "account": account, "id": id,
                      "date": iso(date), "subject": subject}))
        },
    )?)
}

/// The shortest chain of people from `from` (your own addresses when None) to
/// `to`, at most `max_hops` long. Your addresses are never a middle hop: every
/// chain would run through you otherwise.
pub fn path(db: &Connection, from: Option<&str>, to: &str, max_hops: usize) -> Result<Value> {
    let own = own(db)?;
    let mut adj: HashMap<String, Vec<(String, i64)>> = HashMap::new();
    {
        let mut st = db.prepare("SELECT src, dst, n FROM edges")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        for row in rows {
            let (a, b, n) = row?;
            adj.entry(a.clone()).or_default().push((b.clone(), n));
            adj.entry(b).or_default().push((a, n));
        }
    }
    // Stronger ties first, so among chains of one length the first found leans on them.
    for v in adj.values_mut() {
        v.sort_by_key(|x| std::cmp::Reverse(x.1));
    }
    let starts: Vec<String> = match from {
        Some(f) => vec![f.to_string()],
        None => own.iter().cloned().collect(),
    };
    let mut prev: HashMap<String, String> = HashMap::new();
    let mut depth: HashMap<String, usize> = HashMap::new();
    let mut queue = VecDeque::new();
    for s in &starts {
        depth.insert(s.clone(), 0);
        queue.push_back(s.clone());
    }
    let mut found = starts.iter().any(|s| s == to);
    while let Some(cur) = queue.pop_front() {
        if found {
            break;
        }
        let d = depth[&cur];
        if d >= max_hops {
            continue;
        }
        // A middle hop is never you, and never a start other than where it began.
        if d > 0 && own.contains(&cur) {
            continue;
        }
        for (next, _) in adj.get(&cur).map(Vec::as_slice).unwrap_or_default() {
            if depth.contains_key(next) {
                continue;
            }
            depth.insert(next.clone(), d + 1);
            prev.insert(next.clone(), cur.clone());
            if next == to {
                found = true;
                break;
            }
            queue.push_back(next.clone());
        }
    }
    if !found {
        return Ok(json!({"to": to, "found": false, "max_hops": max_hops}));
    }
    let mut chain = vec![to.to_string()];
    while let Some(p) = prev.get(chain.last().expect("non-empty")) {
        chain.push(p.clone());
    }
    chain.reverse();
    let mut hops = Vec::new();
    for w in chain.windows(2) {
        hops.push(json!({"from": w[0], "to": w[1], "via": link(db, &w[0], &w[1])?}));
    }
    let people: Vec<Value> = chain
        .iter()
        .map(|e| Ok(json!({"email": e, "name": name_of(db, e)?, "you": own.contains(e)})))
        .collect::<Result<_>>()?;
    Ok(json!({"found": true, "length": hops.len(), "people": people, "hops": hops}))
}

/// The first message `email` appears in, and who else was on it: who wrote it,
/// who was copied. When someone other than you or them wrote it, that is
/// usually the introduction.
pub fn intro(db: &Connection, email: &str) -> Result<Value> {
    let own = own(db)?;
    let first: Option<(i64, String, String, i64, String)> = db
        .query_row(
            "SELECT m.rowid, m.account, m.id, m.date_ms, m.subject FROM addrs a \
             JOIN messages m ON m.rowid = a.msg WHERE a.email = ? ORDER BY m.date_ms LIMIT 1",
            [email],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    let Some((rowid, account, id, date, subject)) = first else {
        bail!("{email} is in no message");
    };
    let mut st = db.prepare("SELECT role, email, ifnull(name, '') FROM addrs WHERE msg = ?")?;
    let on: Vec<(String, String, String)> = st
        .query_map([rowid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let sender = on.iter().find(|(role, _, _)| role == "from");
    let how = match sender {
        Some((_, e, _)) if e == email => "they wrote first",
        Some((_, e, _)) if own.contains(e) => "you wrote first",
        Some(_) => "introduced: someone else wrote, with them on it",
        None => "unknown",
    };
    let others: Vec<Value> = on
        .iter()
        .filter(|(_, e, _)| e != email && !own.contains(e))
        .map(|(role, e, n)| json!({"role": role, "email": e, "name": n}))
        .collect();
    let subject = masked_subject(db, &account, &id, &subject, date)?;
    Ok(json!({
        "email": email, "name": name_of(db, email)?, "first_seen": iso(date), "how": how,
        "message": {"account": account, "id": id, "subject": subject},
        "others_on_it": others,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::{Addr, Message};

    #[test]
    fn a_login_code_in_a_subject_is_masked_in_the_graph() {
        // the second is a code only by what the letter under it says
        for (subject, body) in [
            ("Your verification code is 482915", ""),
            ("482915", "Your code is 482915. The heron."),
        ] {
            subject_is_masked(subject, body);
        }
    }

    fn subject_is_masked(subject: &str, body: &str) {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(&dir.path().join("mail.db")).unwrap();
        let addr = |email: &str| Addr {
            name: String::new(),
            email: email.into(),
        };
        let m = Message {
            id: "m1".into(),
            thread_id: "t1".into(),
            date_ms: 1,
            from: vec![addr("hi@bank.com")],
            to: vec![addr("me@x.com")],
            subject: subject.into(),
            body: body.into(),
            ..Default::default()
        };
        crate::store::upsert(&store.db, "work", &m).unwrap();
        refresh(&mut store).unwrap();
        for v in [
            intro(&store.db, "hi@bank.com").unwrap(),
            path(&store.db, Some("me@x.com"), "hi@bank.com", 3).unwrap(),
        ] {
            let text = v.to_string();
            assert!(
                text.contains("[redacted:login-code]") && !text.contains("482915"),
                "{text}"
            );
        }
    }
}
