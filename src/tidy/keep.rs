//! `solomail keep`: hold every inbox to a few letters, and a report of what went.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result};
use serde_json::{Value, json};

use super::{Hands, Trouble, act_on, change, read_only, say_done, scope};
use crate::act::{Action, Applied, Journal, Pick};
use crate::args::Args;
use crate::cli::{pretty, s};
use crate::store::Store;

/// Where `keep --yes` leaves its last report. `keep.jsonl` beside it has every run: a line
/// before the change and one after it, with the same `at`.
pub fn keep_report_path() -> std::path::PathBuf {
    crate::db_path().with_file_name("keep-last.json")
}

/// `solomail keep [-n MAX] [--yes]`: hold every inbox to the owner's rule (inbox::keep_plan).
/// Without --yes it shows what would go; with it, archives (logged, `undo` reverses it).
pub fn keep(a: &Args) -> Result<()> {
    keep_with(a, &Hands::real())
}

pub fn keep_with(a: &Args, h: &Hands) -> Result<()> {
    let (max, json, yes) = (a.num("limit", 10)?, a.on("json"), a.on("yes"));
    let mut store = Store::open(&crate::db_path())?;
    let (mut kept, mut gone) = crate::inbox::keep_plan(&store.db, max)?;
    let (locked, account) = (read_only()?, scope(a)?);
    let ours = |i: &crate::inbox::Item| {
        !locked.contains(&i.account) && account.is_none_or(|a| a == i.account)
    };
    kept.retain(&ours);
    gone.retain(|(i, _)| ours(i));
    let mut report = keep_report(&kept, &gone, max);
    let every = Journal::at(crate::db_path().with_file_name("keep.jsonl"));
    let last = |report: &Value| {
        let path = keep_report_path();
        std::fs::write(&path, pretty(report)).with_context(|| format!("writing {}", path.display()))
    };
    if yes {
        // before the change: what goes past the cap is listed here and never lost silently
        last(&report)?;
        every.log(&report)?;
    }
    if !json {
        say_kept(&report);
    }
    let mut trouble = Trouble::default();
    let accounts = report["accounts"].as_array().map_or(0, Vec::len);
    for i in 0..accounts {
        let account = s(&report["accounts"][i], "account").to_string();
        let picks: Vec<Pick> = (gone.iter().map(|(i, _)| i))
            .filter(|i| i.account == account)
            .map(Pick::from_item)
            .collect();
        if !yes {
            if !json && !picks.is_empty() {
                act_on(h, &mut store, &picks, Action::Archive, false)?;
            }
            continue;
        }
        // one account that cannot be written (no write token, IMAP down) does not stop the rest
        let done = match picks.is_empty() {
            true => Ok(Applied::default()),
            false => change(h, &mut store, &picks, Action::Archive, ""),
        };
        let row = &mut report["accounts"][i];
        let ended = done.and_then(|done| {
            row["archived"] = json!(done.changed);
            if !json && !picks.is_empty() {
                say_done(Action::Archive, &done);
            }
            // one account, so at most one failure
            done.failed
                .into_iter()
                .next()
                .map_or(Ok(()), |(_, e)| Err(e))
        });
        row["applied"] = json!(ended.is_ok());
        // what the mailbox did not take is still in the inbox, and is not listed as archived
        for list in ["important_archived", "people_archived"] {
            let planned = row[list].as_array().cloned().unwrap_or_default();
            let mut went = Vec::new();
            for letter in planned {
                if !crate::act::in_inbox(&store.db, &account, s(&letter, "id"))? {
                    went.push(letter);
                }
            }
            row[list] = json!(went);
        }
        if let Err(e) = ended {
            row["error"] = json!(format!("{e:#}"));
            trouble.add(&account, e);
        }
        last(&report)?;
    }
    if yes {
        report["applied"] = json!(trouble.0.is_empty());
        last(&report)?;
        every.log(&report)?;
    }
    if json {
        println!("{}", pretty(&report));
    }
    trouble.end()
}

/// What stays in each inbox and what goes, before anything is changed.
fn keep_report(
    kept: &[crate::inbox::Item],
    gone: &[(crate::inbox::Item, &'static str)],
    max: usize,
) -> Value {
    let mut accounts: Vec<&str> = kept.iter().map(|i| i.account.as_str()).collect();
    accounts.extend(gone.iter().map(|(i, _)| i.account.as_str()));
    accounts.sort();
    accounts.dedup();
    let line = |i: &crate::inbox::Item| json!({"id": i.id, "from": i.from, "subject": i.subject});
    let per: Vec<Value> = accounts
        .iter()
        .map(|account| {
            let going = || gone.iter().filter(|(i, _)| i.account == *account);
            let of = |group: &str| -> Vec<Value> {
                (going().filter(|(_, g)| *g == group).map(|(i, _)| line(i))).collect()
            };
            let mut groups: BTreeMap<&str, usize> = BTreeMap::new();
            let mut unread = BTreeSet::new();
            for (i, g) in going() {
                *groups.entry(g).or_default() += 1;
                if i.headers_unread {
                    unread.insert(&i.from);
                }
            }
            json!({
                "account": account,
                "kept": kept.iter().filter(|i| i.account == *account).map(line).collect::<Vec<_>>(),
                // past the cap: mail that matters, and people's mail that did not make it
                "important_archived": of("important"),
                "people_archived": of("other"),
                // bulk by their number of letters alone: these may be people
                "headers_unread": unread,
                "archive": groups,
                "applied": false,
            })
        })
        .collect();
    json!({"at": chrono::Utc::now().to_rfc3339(), "max": max, "accounts": per, "applied": false})
}

fn say_kept(report: &Value) {
    let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
    for acc in list(&report["accounts"]) {
        let groups: Vec<String> = (acc["archive"].as_object().into_iter().flatten())
            .map(|(g, n)| format!("{g} {n}"))
            .collect();
        let kept = list(&acc["kept"]);
        println!(
            "── {}: keep {}, archive {}",
            s(&acc, "account"),
            kept.len(),
            groups.join(", ")
        );
        for i in &kept {
            println!("  {}  \"{}\"", s(i, "from"), s(i, "subject"));
        }
        for (what, key) in [
            ("important", "important_archived"),
            ("from people", "people_archived"),
        ] {
            let over = list(&acc[key]);
            for i in over.iter().take(20) {
                println!("  goes, {what}: {}  \"{}\"", s(i, "from"), s(i, "subject"));
            }
            if over.len() > 20 {
                println!(
                    "  … and {} more {what} (--json lists them)",
                    over.len() - 20
                );
            }
        }
        for from in list(&acc["headers_unread"]) {
            println!(
                "  counted as bulk, may be a person: {}",
                from.as_str().unwrap_or("")
            );
        }
    }
}
