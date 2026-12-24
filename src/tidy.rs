//! The commands that look at the inbox and act on it: inbox (the default view),
//! apply, archive, trash, undo, unsubscribe, judge, auth. Every change shows
//! itself first and needs `--yes`.

use std::collections::BTreeSet;
use std::fmt;

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};

use crate::act::{self, Action, Applied, GmailWrite, Journal, Pick};
use crate::approve::{Answer, Reply, note};
use crate::args::Args;
use crate::cli::{graph_store, pretty, s, who};
use crate::google::Google;
use crate::store::Store;

fn writer(account: &str) -> Result<Box<dyn GmailWrite>> {
    let acct = crate::pick(Some(account))?.remove(0);
    if acct.imap.is_some() {
        return Ok(Box::new(crate::imap::Writer::connect(&acct)?));
    }
    Ok(Box::new(Google::connect_write(&acct)?))
}

/// A mailbox to read headers from.
fn reader(account: &str) -> Result<Box<dyn GmailWrite>> {
    let acct = crate::pick(Some(account))?.remove(0);
    Ok(match acct.imap {
        Some(_) => Box::new(crate::imap::Writer::connect(&acct)?),
        None => Box::new(Google::connect(&acct)?),
    })
}

/// A mailbox by its account's name.
type Open<'a> = &'a dyn Fn(&str) -> Result<Box<dyn GmailWrite>>;

/// What a command changes mail with: the journal it writes, a mailbox to write to and one to
/// read headers from, the approval window (action, title, text), and the one-click POST with
/// its HTTP status. The tests give their own.
pub struct Hands<'a> {
    pub journal: Journal,
    pub writer: Open<'a>,
    pub reader: Open<'a>,
    pub confirm: &'a dyn Fn(&str, &str, &str) -> Result<Reply>,
    pub post: &'a dyn Fn(&str) -> Result<u16>,
}

impl Hands<'_> {
    pub fn real() -> Self {
        Self {
            journal: Journal::here(),
            writer: &writer,
            reader: &reader,
            confirm: &crate::approve::decide,
            post: &act::one_click,
        }
    }

    /// Go on only when the owner said yes in the window, or no window is asked for.
    fn approved(&self, action: &str, title: &str, body: &str) -> Result<()> {
        let reply = (self.confirm)(action, title, body)?;
        let Some(why) = reply.refusal() else {
            return Ok(());
        };
        let declined = reply.answer == Answer::Refused;
        Err(NotApproved { declined, why }.into())
    }
}

/// The owner did not say yes in the window. A no is final; a window nobody answered, or one
/// that did not open, may be tried again. The exit codes are those of `send`.
#[derive(Debug, Clone)]
pub struct NotApproved {
    pub declined: bool,
    why: String,
}

impl NotApproved {
    pub fn code(&self) -> i32 {
        if self.declined { 4 } else { 5 }
    }
}

impl std::error::Error for NotApproved {}

impl fmt::Display for NotApproved {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Not approved, so not done: {}", self.why)
    }
}

/// What went wrong in a command that goes on after a failure: said at once, and the command's
/// error in the end.
#[derive(Default)]
struct Trouble(Vec<(String, anyhow::Error)>);

impl Trouble {
    fn add(&mut self, what: &str, e: anyhow::Error) {
        note(&format!("{what}: {e:#}"));
        self.0.push((what.to_string(), e));
    }

    fn end(self) -> Result<()> {
        if self.0.is_empty() {
            return Ok(());
        }
        let what: Vec<&str> = self.0.iter().map(|(what, _)| what.as_str()).collect();
        let e = anyhow!("not everything was done, see above: {}", what.join(", "));
        // only the window stood in the way: the exit code says so, and a no outweighs silence
        let asked = self.0.iter().map(|(_, e)| e.downcast_ref::<NotApproved>());
        let Some(asked) = asked.collect::<Option<Vec<_>>>() else {
            return Err(e);
        };
        let first = asked.iter().find(|n| n.declined).or(asked.first());
        Err(match first {
            Some(n) => e.context((*n).clone()),
            None => e,
        })
    }
}

/// Accounts nothing can be changed in (Mailroom): their mail is in no action.
fn read_only() -> Result<Vec<String>> {
    let all = crate::accounts()?.into_iter();
    let locked = all.filter(|a| a.mailroom.is_some());
    Ok(locked.map(|a| a.name).collect())
}

fn show_picks(picks: &[Pick], n: usize) {
    for p in picks.iter().take(n) {
        println!(
            "  {}  {:4} {}  {}  \"{}\"",
            p.date, p.account, p.id, p.from, p.subject
        );
    }
    if picks.len() > n {
        println!("  … and {} more", picks.len() - n);
    }
}

/// The picks as the approval window lists them.
fn picks_text(picks: &[Pick], n: usize) -> String {
    let mut out: Vec<String> = picks
        .iter()
        .take(n)
        .map(|p| format!("{}  {}  {}  \"{}\"", p.date, p.account, p.from, p.subject))
        .collect();
    if picks.len() > n {
        out.push(format!("… and {} more", picks.len() - n));
    }
    out.join("\n")
}

/// A sender to unsubscribe from, and the letter whose header says how.
struct Target {
    sender: String,
    account: String,
    id: String,
}

/// Unsubscribing tells each sender: one window for the whole list.
fn approve_unsubscribe(h: &Hands, targets: &[Target]) -> Result<()> {
    let senders: Vec<&str> = targets.iter().map(|t| t.sender.as_str()).collect();
    let body = format!(
        "One-click unsubscribe (RFC 8058) from:\n\n{}",
        senders.join("\n")
    );
    h.approved(
        "unsubscribe",
        &format!("Unsubscribe from {} sender(s)?", senders.len()),
        &body,
    )
}

/// Run `action` on `picks`, or say what it would do.
fn act_on(h: &Hands, store: &mut Store, picks: &[Pick], action: Action, yes: bool) -> Result<()> {
    if picks.is_empty() {
        println!("Nothing to {}.", action.name());
        return Ok(());
    }
    if !yes {
        println!("Would {} {} message(s):", action.name(), picks.len());
        show_picks(picks, 12);
        println!("Run again with --yes to do it (`solomail undo` reverses it).");
        return Ok(());
    }
    let done = change(h, store, picks, action, "")?;
    say_done(action, &done);
    done.whole().map(drop)
}

/// Ask in the window, then change the mail. `note` goes above the list the owner reads.
fn change(
    h: &Hands,
    store: &mut Store,
    picks: &[Pick],
    action: Action,
    note: &str,
) -> Result<Applied> {
    let title = format!("{} {} message(s)?", action.name(), picks.len());
    let body = format!("{note}{}", picks_text(picks, 40));
    h.approved(action.name(), &title, &body)?;
    Ok(act::apply(&h.journal, store, picks, action, h.writer))
}

fn say_done(action: Action, done: &Applied) {
    let undo = match done.changed {
        0 => "",
        _ => " `solomail undo --yes` reverses it.",
    };
    println!("{}: {} message(s).{undo}", action.name(), done.changed);
    if !done.missing.is_empty() {
        println!(
            "  no longer in the mailbox, left out: {}",
            done.missing.join(" ")
        );
    }
}

pub fn inbox(a: &Args) -> Result<()> {
    let days = a.val("days").map(str::parse).transpose()?.unwrap_or(3i64);
    let store = graph_store()?;
    if a.on("judge") {
        judge_recent(&store, days)?;
    }
    let v = crate::inbox::view(&store.db, days, chrono::Utc::now().timestamp_millis())?;
    if a.on("json") {
        println!("{}", pretty(&v));
        return Ok(());
    }
    let n = a.num("limit", 15)?;
    let important = v["important"].as_array().cloned().unwrap_or_default();
    println!(
        "Inbox, last {days} day(s): {} new, {} that matter\n",
        v["new_in_inbox"],
        important.len()
    );
    for m in important.iter().take(n) {
        let verdict = m["verdict"]["action"]
            .as_str()
            .map(|x| format!("  [{x}]"))
            .unwrap_or_default();
        println!(
            "{}  {:4} {}  {}{}\n    {}",
            s(m, "date"),
            s(m, "account"),
            s(m, "id"),
            s(m, "from"),
            verdict,
            s(m, "subject")
        );
    }
    if important.len() > n {
        println!("… and {} more (-n to see them)", important.len() - n);
    }
    let groups = v["groups"].as_array().cloned().unwrap_or_default();
    if !groups.is_empty() {
        println!("\nThe rest:");
    }
    for g in &groups {
        let senders: Vec<String> = g["top_senders"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|t| format!("{} ({})", s(t, "from"), t["messages"]))
            .collect();
        let name = s(g, "group");
        let cmd = if name == "other" {
            String::new()
        } else {
            let plan = s(&v, "plan");
            format!("\n    → solomail apply {name} --plan {plan} --yes")
        };
        println!(
            "  {:13} {:>4}  {}\n    {}{cmd}",
            name,
            g["messages"],
            s(g, "action"),
            senders.join(", ")
        );
    }
    if let Some(line) = auth_summary(&store)? {
        println!("\n{line}");
    }
    Ok(())
}

/// Judge the inbox's recent messages that have no verdict.
fn judge_recent(store: &Store, days: i64) -> Result<()> {
    let Some(j) = crate::judge::Judge::from_env()? else {
        bail!(
            "--judge needs TYPESAFE_API_KEY, the Keychain item `typesafe-api-key`, or TYPESAFE_BASE_URL"
        );
    };
    let since = chrono::Utc::now().timestamp_millis() - days * 86_400_000;
    let keys: Vec<(String, String)> = crate::inbox::items(&store.db, since, i64::MAX)?
        .into_iter()
        .map(|i| (i.account, i.id))
        .collect();
    let (done, failed) = crate::judge::messages(&store.db, &j, &keys)?;
    if done + failed > 0 {
        eprintln!(
            "decision model ({}): {done} judged, {failed} failed",
            j.model()
        );
    }
    Ok(())
}

pub fn apply(a: &Args) -> Result<()> {
    apply_with(a, &Hands::real())
}

/// Do what a view suggested: the view `--plan` names, or the owner's own newest one. A group,
/// an account or a sender that fails does not stop the rest.
pub fn apply_with(a: &Args, h: &Hands) -> Result<()> {
    let group = a.arg(0, "a group from the inbox plan (or `all`)")?;
    let plan = crate::inbox::plan(a.val("plan"))?;
    let names: Vec<String> = if group == "all" {
        plan["groups"]
            .as_object()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    } else {
        vec![group.to_string()]
    };
    let locked = read_only()?;
    let mut store = Store::open(&crate::db_path())?;
    let mut trouble = Trouble::default();
    for name in names {
        let (g, age) = crate::inbox::plan_group(&store.db, &plan, &name)?;
        if age > 24 * 60 {
            bail!(
                "the plan is {} hours old: run `solomail` again first",
                age / 60
            );
        }
        println!("── {name} (plan {} made {age} min ago)", s(&plan, "id"));
        if g["dropped"].as_u64().unwrap_or(0) > 0 {
            println!(
                "  {} left out: gone from the inbox since, or starred, protected or answered",
                g["dropped"]
            );
        }
        let mine: Vec<&Value> = (g["picks"].as_array().into_iter().flatten())
            .filter(|p| !locked.iter().any(|l| p["account"] == **l))
            .collect();
        if g["unsubscribe"] == true {
            let senders: BTreeSet<&str> = mine.iter().filter_map(|p| p["email"].as_str()).collect();
            if let Err(e) = unsubscribe_all(h, &store, &senders, a.on("yes"), &mut trouble) {
                trouble.add("unsubscribe", e);
            }
        }
        let picks: Vec<Pick> = mine.into_iter().map(Pick::from_hit).collect();
        let action = if g["action"] == "trash" {
            Action::Trash
        } else {
            Action::Archive
        };
        if let Err(e) = act_on(h, &mut store, &picks, action, a.on("yes")) {
            trouble.add(&name, e);
        }
    }
    trouble.end()
}

/// Unsubscribe from these senders, less those that took one already, or say what is there.
fn unsubscribe_all(
    h: &Hands,
    store: &Store,
    senders: &BTreeSet<&str>,
    yes: bool,
    trouble: &mut Trouble,
) -> Result<()> {
    let locked = read_only()?;
    let mut targets = Vec::new();
    for sender in senders {
        let Some((account, id)) = act::latest_from(&store.db, sender, None, &locked)? else {
            println!("  {sender}: no message from them in the index");
            continue;
        };
        if let Some(at) = h.journal.unsubscribed(sender, &account)? {
            println!(
                "  {sender}: unsubscribed at {at}, not asked again (`solomail unsubscribe {sender} --yes` does)"
            );
            continue;
        }
        targets.push(Target {
            sender: sender.to_string(),
            account,
            id,
        });
    }
    if yes && !targets.is_empty() {
        approve_unsubscribe(h, &targets)?;
    }
    for t in &targets {
        if let Err(e) = unsubscribe_one(h, t, yes) {
            trouble.add(&t.sender, e);
        }
    }
    Ok(())
}

/// Where `keep --yes` leaves its last report.
pub fn keep_report_path() -> std::path::PathBuf {
    crate::db_path().with_file_name("keep-last.json")
}

/// `solomail keep [-n MAX] [--yes]`: hold every inbox to the owner's rule (inbox::keep_plan).
/// Without --yes it shows what would go; with it, archives (logged, `undo` reverses it).
pub fn keep(a: &Args) -> Result<()> {
    keep_with(a, &Hands::real())
}

pub fn keep_with(a: &Args, h: &Hands) -> Result<()> {
    let max = a.num("limit", 10)?;
    let mut store = Store::open(&crate::db_path())?;
    let (mut kept, mut gone) = crate::inbox::keep_plan(&store.db, max)?;
    let locked = read_only()?;
    kept.retain(|i| !locked.contains(&i.account));
    gone.retain(|(i, _)| !locked.contains(&i.account));
    let mut groups: std::collections::BTreeMap<(&str, &str), usize> = Default::default();
    for (it, g) in &gone {
        *groups.entry((it.account.as_str(), *g)).or_default() += 1;
    }
    let mut accounts: Vec<&str> = kept.iter().map(|i| i.account.as_str()).collect();
    accounts.extend(gone.iter().map(|(i, _)| i.account.as_str()));
    accounts.sort();
    accounts.dedup();
    let report = {
        let per: Vec<Value> = accounts
            .iter()
            .map(|acc| {
                json!({
                    "account": acc,
                    "kept": kept.iter().filter(|i| i.account == *acc)
                        .map(|i| json!({"id": i.id, "from": i.from, "subject": i.subject}))
                        .collect::<Vec<_>>(),
                    "important_archived": gone.iter().filter(|(i, g)| i.account == *acc && *g == "important")
                        .map(|(i, _)| json!({"id": i.id, "from": i.from, "subject": i.subject}))
                        .collect::<Vec<_>>(),
                    "archive": groups.iter().filter(|((x, _), _)| x == acc)
                        .map(|((_, g), n)| (g.to_string(), json!(n)))
                        .collect::<serde_json::Map<_, _>>(),
                })
            })
            .collect();
        json!({"at": chrono::Utc::now().to_rfc3339(), "max": max, "accounts": per, "applied": a.on("yes")})
    };
    if a.on("yes") {
        // the overflow of important mail is listed here for the daily report, never lost silently
        std::fs::write(keep_report_path(), pretty(&report))?;
    }
    if a.on("json") {
        println!("{}", pretty(&report));
    } else {
        for acc in &accounts {
            let k: Vec<&crate::inbox::Item> = kept.iter().filter(|i| i.account == *acc).collect();
            let g: Vec<String> = groups
                .iter()
                .filter(|((x, _), _)| x == acc)
                .map(|((_, g), n)| format!("{g} {n}"))
                .collect();
            println!("── {acc}: keep {}, archive {}", k.len(), g.join(", "));
            for i in k {
                println!("  {}  \"{}\"", i.from, i.subject);
            }
        }
    }
    let picks: Vec<Pick> = gone
        .iter()
        .map(|(i, _)| Pick {
            account: i.account.clone(),
            id: i.id.clone(),
            from: i.from.clone(),
            subject: i.subject.clone(),
            date: String::new(),
        })
        .collect();
    if a.on("json") && !a.on("yes") {
        return Ok(());
    }
    // one account that cannot be written (no write token, IMAP down) does not stop the rest
    let mut by: std::collections::BTreeMap<String, Vec<Pick>> = Default::default();
    for p in picks {
        by.entry(p.account.clone()).or_default().push(p);
    }
    for (acc, list) in by {
        if let Err(e) = act_on(h, &mut store, &list, Action::Archive, a.on("yes")) {
            eprintln!("{acc}: {e:#}");
        }
    }
    Ok(())
}

pub fn by_query(a: &Args, action: Action) -> Result<()> {
    let out = by_query_with(a, action, &Hands::real())?;
    if a.on("json") {
        println!("{}", pretty(&out));
    }
    failures(&out)
}

/// Archive or trash what a query finds, read strictly (`crate::select_at`): a condition that
/// cannot be applied is an error, never a wider search. Returns what `--json` prints.
pub fn by_query_with(a: &Args, action: Action, h: &Hands) -> Result<Value> {
    let q = a.words(
        0,
        "a query (words and Gmail operators, e.g. 'in:inbox from:shop.com')",
    )?;
    // on its own first: with a condition added, an empty query would take the whole inbox
    crate::search::Query::parse_strict(&q, None, chrono::Utc::now().timestamp_millis())?;
    // archiving takes mail out of the inbox and undo puts it back there: nothing else is meant
    let mut q = match action {
        Action::Archive => format!("in:inbox {q}"),
        Action::Trash => q,
    };
    let mut store = Store::open(&crate::db_path())?;
    for name in read_only()? {
        if a.val("account") == Some(name.as_str()) {
            bail!("{name} is a Mailroom inbox, read-only: nothing changes there");
        }
        if act::has_mail(&store.db, &name)? {
            let there = crate::select_at(&crate::db_path(), &q, Some(&name), 1);
            if there.is_ok_and(|(hits, _)| !hits.is_empty()) {
                note(&format!("{name} is read-only: its mail is left out"));
            }
            q.push_str(&format!(" -account:\"{name}\""));
        }
    }
    let (n, json, yes) = (a.num("limit", 500)?, a.on("json"), a.on("yes"));
    let (hits, more) = crate::select_at(&crate::db_path(), &q, a.val("account"), n)?;
    let picks: Vec<Pick> = hits.iter().map(Pick::from_hit).collect();
    let mut above = String::new();
    if more {
        above = format!("More mail matches than the limit: only {n} are taken (-n).\n");
        note(above.trim_end());
    }
    let mut out = json!({"action": action.name(), "matched": picks.len(), "limit": n, "more": more,
        "applied": false, "messages": picks.iter().map(Pick::json).collect::<Vec<_>>()});
    if !yes || picks.is_empty() {
        if !json {
            act_on(h, &mut store, &picks, action, yes)?;
        }
        return Ok(out);
    }
    let done = change(h, &mut store, &picks, action, &above)?;
    if !json {
        say_done(action, &done);
    }
    out["applied"] = json!(true);
    out["changed"] = json!(done.changed);
    out["missing"] = json!(done.missing);
    out["failed"] = json!(done.failed_json());
    Ok(out)
}

/// The accounts a JSON result says failed, as the command's error.
fn failures(out: &Value) -> Result<()> {
    let failed: Vec<String> = (out["failed"].as_array().into_iter().flatten())
        .map(|f| format!("{}: {}", s(f, "account"), s(f, "error")))
        .collect();
    if !failed.is_empty() {
        bail!("{}", failed.join("; "));
    }
    Ok(())
}

pub fn undo(a: &Args) -> Result<()> {
    undo_with(a, &Hands::real())
}

/// Reverse the newest run not undone yet, in every account it changed.
pub fn undo_with(a: &Args, h: &Hands) -> Result<()> {
    let run = h.journal.last_run()?;
    if run.is_empty() {
        println!("Nothing to undo.");
        return Ok(());
    }
    let what = |c: &act::Change| {
        let (action, n) = (c.action.name(), c.ids.len());
        format!("{action} of {n} message(s) in {} at {}", c.account, c.at)
    };
    if !a.on("yes") {
        println!("Would undo:");
        for c in &run {
            println!("  {}", what(c));
            say_unrecorded(c);
        }
        println!("Run again with --yes to do it.");
        return Ok(());
    }
    let mut store = Store::open(&crate::db_path())?;
    let mut left = Vec::new();
    for u in act::undo(&h.journal, &mut store, &run, h.writer) {
        println!("Undone: {} ({} restored).", what(&u.change), u.back.len());
        if !u.missing.is_empty() {
            println!("  no longer in the mailbox: {}", u.missing.join(" "));
        }
        for (id, folder) in &u.elsewhere {
            println!("  {id}: folder {folder} is gone, it is in the inbox now");
        }
        say_unrecorded(&u.change);
        let account = &u.change.account;
        if let Some(e) = &u.failed {
            let not: Vec<&str> = (u.change.ids.iter().map(String::as_str))
                .filter(|id| !u.back.iter().chain(&u.missing).any(|x| x == id))
                .collect();
            println!("  still to undo: {}", not.join(" "));
            left.push(format!("{account}: {e:#}"));
        } else if !u.missing.is_empty() {
            left.push(format!("{account}: {} not restored", u.missing.len()));
        } else if u.change.ids.is_empty() {
            left.push(format!(
                "{account}: the run was cut off, nothing to restore"
            ));
        }
    }
    if !left.is_empty() {
        bail!("not everything was undone: {}", left.join("; "));
    }
    Ok(())
}

/// Letters a cut-off run meant to change. Undo leaves them alone: most were never reached.
fn say_unrecorded(c: &act::Change) {
    if !c.unrecorded.is_empty() {
        let ids: Vec<&str> = c.unrecorded.iter().map(String::as_str).collect();
        println!(
            "  the run was cut off: no record that these changed, look before trusting them: {}",
            ids.join(" ")
        );
    }
}

/// Read a sender's List-Unsubscribe and use its one-click URL (with `yes`).
fn unsubscribe_one(h: &Hands, t: &Target, yes: bool) -> Result<()> {
    let sender = &t.sender;
    let api = (h.reader)(&t.account)?;
    let headers = api.headers(&t.id, &["List-Unsubscribe", "List-Unsubscribe-Post"])?;
    let u = act::parse_unsubscribe(&headers);
    match (&u.one_click, yes) {
        (Some(url), true) => {
            let status = (h.post)(url)?;
            act::log_unsubscribe(&h.journal, &t.account, sender, url, status)?;
            println!("  {sender}: one-click unsubscribe sent (HTTP {status})");
        }
        (Some(url), false) => println!(
            "  {sender}: one-click unsubscribe available ({})",
            url.split('/').nth(2).unwrap_or("")
        ),
        (None, _) if u.links.is_empty() => println!("  {sender}: no List-Unsubscribe header"),
        (None, _) => println!(
            "  {sender}: no one-click; unsubscribe by hand: {}",
            u.links.join("  ")
        ),
    }
    Ok(())
}

pub fn unsubscribe(a: &Args) -> Result<()> {
    unsubscribe_with(a, &Hands::real())
}

pub fn unsubscribe_with(a: &Args, h: &Hands) -> Result<()> {
    let store = graph_store()?;
    if let Some(sender) = a.pos.first() {
        let (email, _) = crate::graph::resolve(&store.db, sender)
            .or_else(|_| Ok::<_, anyhow::Error>((sender.to_lowercase(), String::new())))?;
        let Some((account, id)) = act::latest_from(&store.db, &email, None, &read_only()?)? else {
            println!("  {email}: no message from them in the index");
            return Ok(());
        };
        let target = Target {
            sender: email,
            account,
            id,
        };
        if a.on("yes") {
            approve_unsubscribe(h, std::slice::from_ref(&target))?;
        }
        unsubscribe_one(h, &target, a.on("yes"))?;
        if !a.on("yes") {
            println!("Run again with --yes to unsubscribe.");
        }
        return Ok(());
    }
    let days = a.val("days").map(str::parse).transpose()?.unwrap_or(90i64);
    let rows = act::unsubscribe_candidates(&store.db, days, a.num("limit", 25)?)?;
    if a.on("json") {
        println!("{}", pretty(&Value::Array(rows)));
        return Ok(());
    }
    println!(
        "Senders you never wrote to, last {days} days, most unread first:\n{:>5} {:>7} {:>6}  {:16}  sender",
        "msgs", "unread", "inbox", "last"
    );
    for r in &rows {
        println!(
            "{:>5} {:>6.0}% {:>6}  {:16}  {}",
            r["messages"],
            r["unread_share"].as_f64().unwrap_or(0.0) * 100.0,
            r["in_inbox"],
            s(r, "last"),
            who(r)
        );
    }
    println!(
        "\n→ solomail unsubscribe <sender> [--yes]   (one-click where the sender supports it)"
    );
    Ok(())
}

/// Label people with the decision model.
pub fn judge(a: &Args) -> Result<()> {
    let store = graph_store()?;
    let Some(j) = crate::judge::Judge::from_env()? else {
        bail!(
            "judge needs TYPESAFE_API_KEY, the Keychain item `typesafe-api-key`, or TYPESAFE_BASE_URL"
        );
    };
    let n = a.num("limit", 50)?;
    let (done, failed) = crate::judge::people(&store.db, &j, n)?;
    println!(
        "decision model ({}): {done} people labelled, {failed} failed",
        j.model()
    );
    let mut st = store
        .db
        .prepare("SELECT kind, count(*) FROM kinds GROUP BY kind ORDER BY 2 DESC")?;
    let rows: Vec<(String, i64)> = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (k, c) in rows {
        println!("  {k:12} {c}");
    }
    Ok(())
}

pub fn auth(a: &Args) -> Result<()> {
    let store = graph_store()?;
    let mut domains: Vec<String> = a.pos.iter().map(|d| d.to_lowercase()).collect();
    if domains.is_empty() {
        domains = crate::auth::own_domains(&store.db)?;
        if let Some(n) = a.val("contacts") {
            domains.extend(crate::auth::contact_domains(&store.db, n.parse()?)?);
        }
    }
    if domains.is_empty() {
        println!(
            "No domains of your own (freemail is the provider's). Name one: solomail auth example.com"
        );
        return Ok(());
    }
    let shared = crate::auth::shared_keys();
    // Selectors no common list holds: named, or read from a mail's raw headers (s= of d=<domain>).
    let named: Vec<String> = a
        .val("selectors")
        .map(|s| s.split(',').map(str::to_string).collect())
        .unwrap_or_default();
    let headers = match a.val("headers") {
        Some(f) => std::fs::read_to_string(f).with_context(|| format!("reading {f}"))?,
        None => String::new(),
    };
    let mut results = Vec::new();
    for d in &domains {
        let mut extra = named.clone();
        extra.extend(crate::auth::selectors_from_headers(&headers, d));
        match crate::auth::check(d, &shared, &extra) {
            Ok(r) => results.push(r),
            Err(e) => results.push(json!({"domain": d, "error": format!("{e:#}")})),
        }
    }
    // Own domains are remembered for the inbox view.
    if a.pos.is_empty() {
        store.db.execute(
            "INSERT INTO meta(k, v) VALUES('auth', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            [json!({"at": chrono::Utc::now().timestamp(), "results": results}).to_string()],
        )?;
    }
    if a.on("json") {
        println!("{}", pretty(&Value::Array(results)));
        return Ok(());
    }
    for r in &results {
        if let Some(e) = r["error"].as_str() {
            println!("\n{}\n  lookup failed: {e}", s(r, "domain"));
            continue;
        }
        let keys: Vec<String> = r["dkim"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|k| {
                if k["revoked"] == true {
                    format!("{}:revoked", s(k, "selector"))
                } else {
                    format!("{}:{}", s(k, "selector"), k["bits"])
                }
            })
            .collect();
        println!(
            "\n{}\n  MX     {}\n  SPF    {}\n  DMARC  {}\n  DKIM   {}",
            s(r, "domain"),
            join(&r["mx"]),
            join(&r["spf"]),
            r["dmarc"].as_str().unwrap_or("none"),
            if keys.is_empty() {
                "none found".into()
            } else {
                keys.join(", ")
            }
        );
        let findings = r["findings"].as_array().cloned().unwrap_or_default();
        for f in &findings {
            println!("  - {}", f.as_str().unwrap_or(""));
        }
        if findings.is_empty() {
            println!("  ok: nothing to fix");
        }
    }
    Ok(())
}

fn join(v: &Value) -> String {
    let parts: Vec<&str> = v
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if parts.is_empty() {
        "none".into()
    } else {
        parts.join(" | ")
    }
}

/// One line for the inbox view from the last `solomail auth` run.
fn auth_summary(store: &Store) -> Result<Option<String>> {
    let v: Option<String> = rusqlite::OptionalExtension::optional(store.db.query_row(
        "SELECT v FROM meta WHERE k = 'auth'",
        [],
        |r| r.get(0),
    ))?;
    let Some(v) = v else {
        return Ok(Some(
            "Mail auth of your domains: not checked yet (solomail auth)".into(),
        ));
    };
    let v: Value = serde_json::from_str(&v)?;
    let age_days = (chrono::Utc::now().timestamp() - v["at"].as_i64().unwrap_or(0)) / 86_400;
    let bad: Vec<String> = v["results"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| r["findings"].as_array().is_some_and(|f| !f.is_empty()))
        .map(|r| {
            format!(
                "{} ({})",
                s(r, "domain"),
                r["findings"].as_array().map_or(0, Vec::len)
            )
        })
        .collect();
    let stale = if age_days >= 7 {
        format!(", checked {age_days} days ago")
    } else {
        String::new()
    };
    Ok(Some(if bad.is_empty() {
        format!("Mail auth of your domains: ok{stale}")
    } else {
        format!(
            "Mail auth: findings on {}{stale} → solomail auth",
            bad.join(", ")
        )
    }))
}
