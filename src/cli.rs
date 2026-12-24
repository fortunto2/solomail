//! The commands: login, sync, search, thread, people, graph, status (and `mcp`, in
//! main.rs). See tidy.rs for inbox actions and send.rs for Gmail drafts and sending.

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use super::google::{self, Google};
use super::store::Store;
use super::sync::{self, Options};
use crate::args::Args;

pub const USAGE: &str =
    "solomail — a local index of Gmail boxes: what matters, who is who, what to clear

  solomail [--days N] [--judge] [-n N]    the inbox: what matters from the last N days (3),
                                          then the rest in groups, each with an action;
                                          --judge asks the decision model (Jev) first
  solomail apply GROUP|all [--plan ID] [--yes]
                                          do what an inbox view suggested for a group: the
                                          view with that plan id, or your own last one
  solomail keep [-n MAX] [--yes]          hold each inbox to MAX (10) messages that need you:
                                          protected labels, then important, then people;
                                          the rest archived (never trashed), logged
  solomail archive QUERY [--yes]          take matching mail out of the inbox
  solomail trash QUERY [--yes]            move matching mail to Gmail's trash (30 days)
  solomail undo [--yes]                   reverse the last command that archived or trashed,
                                          in every account it changed
                                          (all of these take --account A for one box)
  solomail unsubscribe [SENDER] [--yes]   senders to unsubscribe from; with SENDER, the
                                          RFC 8058 one-click POST (never sends mail);
                                          --yes takes a whole address, not part of one
  solomail judge [-n N]                   the decision model labels your N top people
  solomail identities [--account A]       list Gmail send-as addresses and verification
  solomail send --account A --from EMAIL --to EMAIL[,..] [--cc EMAIL[,..]]
      --subject S --body-file F [--name NAME] [--reply-to-thread ID] [--yes]
                                          create a Gmail draft, or send with --yes
  solomail send --account A --draft ID --yes
                                          send that draft as Gmail holds it; --yes needs the
                                          account's email in the config. --again: an identical
                                          letter once more; --handover: a reply to somebody
                                          who is not in the thread
  solomail auth [DOMAIN..] [--contacts N] SPF, DMARC and DKIM key sizes of your domains
      [--selectors a,b] [--headers FILE]  also try these DKIM selectors / the s= a raw mail signed with
                                          (or of your N top correspondents' domains)

  solomail login --account A|all          browser consent, refresh token into the OS
           [--from-gws] [--write]         keystore; --from-gws takes gws's token; --write
                                          asks for gmail.modify (including drafts)
  solomail sync [--account A]             full import the first time (resumable), then
           [-n N] [--workers N] [--rate R]  incremental from Gmail's history; then up to
           [--backfill SECONDS]           SECONDS in all (10; 0: none) reading the
                                          headers of older mail (auth verdicts, lists)
  solomail search QUERY [--account A] [-n N]
                                          words plus Gmail operators: from: to: label: in:
                                          is: has:attachment after: before: newer_than:
                                          older_than: account: thread:; a leading - negates
  solomail thread ID [--account A]        a whole thread (thread or message id), bodies
  solomail attachment ID [--index N | --name F] [--account A] [--out DIR] [--full]
                                          list a message's attachments; with --index or --name
                                          save it (never over a different file) and print a
                                          preview (image <= 1200 px) or the PDF text
  solomail people [FILTER] [--account A] [-n N]
                                          who wrote, who got mail from you, two-way threads
  solomail graph PERSON [-n N]            whom a person corresponds with, both ways
  solomail path [A] B [-n HOPS]           the shortest chain of people from A (or you)
                                          to B, each hop with the message linking it
  solomail intro PERSON                   the first message they appear in, who was on it
  solomail status                         accounts, tokens, counts, cursors
  solomail rules                          inbox weights and rules in force (rules.toml), checked
  solomail mcp                            MCP server on stdio (read-only): mail_search,
                                          mail_people, mail_graph, mail_inbox, mail_attachment

Every command that reads mail takes --json. Without --yes, send saves a draft and inbox actions
print a preview. Every change is logged (~/.solo/mail/actions.jsonl).
By default, send, trash and unsubscribe with --yes open an approval window when
~/.solo/bin/approve is installed (Touch ID or password). SOLOMAIL_APPROVE=off or
[approve] window = [] disables it. Add \"archive\" to the defaults to ask for it too.
Exit codes: 4 the owner declined in the window, 5 nobody answered it or it did not open;
send also: 1 not sent, 2 a wrong --from, 3 not known whether Gmail took it (look in Sent).

Accounts: ~/.solo/mail/accounts.toml (SOLOMAIL_ACCOUNTS), one table per box:
  [accounts.work]
  gws = \"~/.config/gws-work\"   # the gws config dir whose client_secret.json to use
  email = \"me@example.com\"     # optional: the login must be this address
  query = \"newer_than:3y\"      # optional: limits what the full import lists
  rate = 2.5                   # optional: gets/s at most, room for gws in a small quota
  [inbox]                      # optional: labels (by name, prefix = subtree) that
  important = [\"Finance\"]      # make mail matter, or not
  noise = [\"Noise\"]
  [accounts.icloud]            # an IMAP box instead (iCloud, Fastmail...):
  imap = \"imap.mail.me.com\"    # TLS on 993; `pbpaste | solomail login --account icloud`
  email = \"me@icloud.com\"      # keeps its app password in the keystore
Without it, every ~/.config/gws-<name>/ with a client_secret.json is account <name>.
Index: ~/.solo/mail/mail.db (SOLOMAIL_DB).";

pub(crate) fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string())
}

pub(crate) fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

/// Run a command line. When the owner's window did not say yes to a change, the exit code is
/// 4 for a no and 5 for no answer, as `send` ends.
pub fn run(raw: &[String]) -> Result<()> {
    let done = dispatch(raw);
    if let Err(e) = &done
        && let Some(refused) = e.downcast_ref::<crate::tidy::NotApproved>()
    {
        crate::approve::note(&format!("Error: {e:#}"));
        std::process::exit(refused.code());
    }
    done
}

/// The options of the commands that change mail and how many words they read; None for a command
/// that only reads.
fn takes(command: &str) -> Option<(&'static [&'static str], usize)> {
    const QUERY: usize = usize::MAX;
    Some(match command {
        "apply" => (&["account", "plan", "yes", "json"], 1),
        "archive" | "trash" => (&["account", "limit", "yes", "json"], QUERY),
        "keep" => (&["account", "limit", "yes", "json"], 0),
        "undo" => (&["account", "yes", "json"], 0),
        "unsubscribe" => (&["account", "days", "limit", "yes", "json"], QUERY),
        _ => return None,
    })
}

fn dispatch(raw: &[String]) -> Result<()> {
    // No command, or only options: the inbox view.
    let Some(sub) = raw
        .first()
        .filter(|s| !s.starts_with('-') || s.as_str() == "-h" || s.as_str() == "--help")
    else {
        return crate::tidy::inbox(&Args::parse(raw)?);
    };
    if sub == "send" {
        return crate::send::send(&Args::parse_send(&raw[1..])?);
    }
    let a = Args::parse(&raw[1..])?;
    if let Some((takes, words)) = takes(sub) {
        a.only(sub, takes, words)?;
    }
    match sub.as_str() {
        "inbox" => crate::tidy::inbox(&a),
        "apply" => crate::tidy::apply(&a),
        "keep" => crate::tidy::keep(&a),
        "archive" => crate::tidy::by_query(&a, crate::act::Action::Archive),
        "trash" => crate::tidy::by_query(&a, crate::act::Action::Trash),
        "undo" => crate::tidy::undo(&a),
        "unsubscribe" => crate::tidy::unsubscribe(&a),
        "judge" => crate::tidy::judge(&a),
        "auth" => crate::tidy::auth(&a),
        "identities" => crate::send::identities(&a),
        "login" => login(&a),
        "sync" => sync_cmd(&a),
        "search" => search(&a),
        "thread" => thread(&a),
        "attachment" => attachment(&a),
        "people" => people(&a),
        "graph" => graph_cmd(&a),
        "path" => path_cmd(&a),
        "intro" => intro_cmd(&a),
        "status" => status(&a),
        "rules" => {
            print!("{}", crate::rules::effective()?);
            Ok(())
        }
        "-h" | "--help" | "help" => {
            println!("{USAGE}");
            Ok(())
        }
        other => bail!("unknown command: {other}\n\n{USAGE}"),
    }
}

fn login(a: &Args) -> Result<()> {
    let Some(name) = a.val("account") else {
        bail!("login needs --account NAME (one browser consent per account)");
    };
    for acct in super::pick((name != "all").then_some(name))? {
        if let Some(host) = &acct.imap {
            imap_login(&acct, host)?;
            continue;
        }
        if let Some(url) = &acct.mailroom {
            mailroom_login(&acct, url)?;
            continue;
        }
        let email = if a.on("from-gws") {
            google::login_from_gws(&acct)?
        } else {
            google::login(&acct, a.on("write"))?
        };
        println!(
            "{}: {email}, token in the {}",
            acct.name,
            crate::keystore::backend()?.name()
        );
    }
    Ok(())
}

/// A Mailroom account stores an API key (a full-access key: reading received mail needs it),
/// read from stdin like the IMAP password, and checks it with one page of received mail.
fn mailroom_login(acct: &super::Account, url: &str) -> Result<()> {
    let mut line = String::new();
    if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        eprint!(
            "{} Mailroom API key (pipe it: pbpaste | solomail login --account {}): ",
            acct.name, acct.name
        );
    }
    std::io::stdin().read_line(&mut line)?;
    let key = line.trim();
    if key.is_empty() {
        bail!("no key on stdin");
    }
    crate::mailroom::set_key(&acct.name, key)?;
    let mut api = crate::mailroom::Api::connect(&acct.name, url)?;
    crate::mailroom::Inbound::page(&mut api, None)
        .context("the key was stored, but reading received mail failed")?;
    println!(
        "{}: {url}, API key in the {}",
        acct.name,
        crate::keystore::backend()?.name()
    );
    Ok(())
}

/// An IMAP box signs in with an app password (iCloud: account.apple.com, Sign-In and
/// Security, App-Specific Passwords). It is read from stdin, so it never sits in argv
/// or shell history: `pbpaste | solomail login --account icloud`.
fn imap_login(acct: &super::Account, host: &str) -> Result<()> {
    use std::io::IsTerminal;
    let user = acct.email.as_deref().unwrap_or_default();
    if std::io::stdin().is_terminal() {
        eprint!("{} app password for {user} (not shown): ", acct.name);
        let _ = std::process::Command::new("stty").arg("-echo").status();
    }
    let mut line = String::new();
    let read = std::io::stdin().read_line(&mut line);
    if std::io::stdin().is_terminal() {
        let _ = std::process::Command::new("stty").arg("echo").status();
        eprintln!();
    }
    read?;
    crate::imap::login(host, user, &acct.name, &line)?;
    println!(
        "{}: {user} on {host}, app password in the {}",
        acct.name,
        crate::keystore::backend()?.name()
    );
    Ok(())
}

fn sync_cmd(a: &Args) -> Result<()> {
    let base = Options {
        workers: a.num("workers", 8)?,
        limit: a.val("limit").map(str::parse).transpose()?,
        progress: !a.on("json"),
        rate: a.val("rate").map(str::parse).transpose()?,
    };
    let mut store = Store::open(&super::db_path())?;
    let (mut reports, mut failed, mut busy) = (vec![], vec![], vec![]);
    // reading older mail's headers shares one budget across every account of the run
    let mut budget = std::time::Duration::from_secs(a.num("backfill", 10)? as u64);
    for acct in super::pick(a.val("account"))? {
        // One sync per account at a time: a scheduled run that finds the first import still
        // going skips the account. Let go when this account is done, not when the run is.
        let _held = match lock(&acct.name)? {
            Ok(f) => f,
            Err(secs) => {
                taken(&store, &acct.name, secs, &mut busy, &mut failed)?;
                continue;
            }
        };
        if let Some(url) = &acct.mailroom {
            let t = std::time::Instant::now();
            let r = crate::mailroom::Api::connect(&acct.name, url)
                .and_then(|mut api| crate::mailroom::sync(&mut store, &acct.name, &mut api));
            match r {
                Ok(r) => {
                    if !a.on("json") {
                        println!(
                            "{}: mailroom {} — {} fetched, {} failed, {} queued ({:.1}s)",
                            acct.name,
                            r.mode,
                            r.fetched,
                            r.failed,
                            r.pending,
                            t.elapsed().as_secs_f64()
                        );
                    }
                    reports.push(json!({"account": acct.name, "mode": r.mode, "fetched": r.fetched,
                        "relabeled": 0, "deleted": 0, "failed": r.failed, "pending": r.pending, "mailroom": url}));
                }
                Err(e) => {
                    eprintln!("{}: sync failed: {e:#}", acct.name);
                    failed.push(acct.name.clone());
                }
            }
            continue;
        }
        if let Some(host) = &acct.imap {
            let t = std::time::Instant::now();
            let user = acct.email.clone().unwrap_or_default();
            let r =
                crate::imap::Server::connect(host, &user, &acct.name, None).and_then(|mut api| {
                    // a server that stopped answering would not answer a goodbye either
                    crate::imap::sync(&mut store, &acct.name, &user, &mut api)
                        .inspect(|_| api.logout())
                });
            match r {
                Ok(r) => {
                    if !a.on("json") {
                        println!(
                            "{}: imap {} — {} fetched, {} relabeled, {} deleted, {} failed ({:.1}s)",
                            acct.name,
                            r.mode,
                            r.fetched,
                            r.relabeled,
                            r.deleted,
                            r.failed,
                            t.elapsed().as_secs_f64()
                        );
                    }
                    reports.push(
                        json!({"account": acct.name, "mode": r.mode, "fetched": r.fetched,
                        "relabeled": r.relabeled, "deleted": r.deleted, "failed": r.failed,
                        "pending": 0, "imap": host}),
                    );
                }
                Err(e) => {
                    eprintln!("{}: sync failed: {e:#}", acct.name);
                    failed.push(acct.name.clone());
                }
            }
            continue;
        }
        let api = match Google::connect(&acct) {
            Ok(api) => api,
            Err(e) => {
                eprintln!("{}: {e:#}", acct.name);
                failed.push(acct.name.clone());
                continue;
            }
        };
        let opt = Options {
            rate: base.rate.or(acct.rate),
            ..base.clone()
        };
        let t = std::time::Instant::now();
        match sync::sync(&mut store, &acct.name, &api, &opt) {
            Ok(r) => {
                // older mail gets its headers read within the run's time budget, so an
                // incremental sync stays seconds long; the next run goes on where this stopped
                let began = std::time::Instant::now();
                let until = began + budget;
                if let Err(e) = crate::store::backfill_auth(&store.db, &acct.name, &api, 200, until)
                {
                    eprintln!("{}: auth backfill: {e:#}", acct.name);
                }
                // and its list headers, newest first, for mail indexed before they were kept
                if let Err(e) =
                    crate::store::backfill_lists(&store.db, &acct.name, &api, 500, until)
                {
                    eprintln!("{}: list backfill: {e:#}", acct.name);
                }
                budget = budget.saturating_sub(began.elapsed());
                if !a.on("json") {
                    println!(
                        "{}: {} — {} fetched, {} relabeled, {} deleted, {} failed, {} queued ({:.1}s)",
                        acct.name,
                        r.mode,
                        r.fetched,
                        r.relabeled,
                        r.deleted,
                        r.failed,
                        r.pending,
                        t.elapsed().as_secs_f64()
                    );
                }
                reports.push(
                    json!({"account": acct.name, "mode": r.mode, "fetched": r.fetched,
                    "relabeled": r.relabeled, "deleted": r.deleted, "failed": r.failed,
                    "pending": r.pending, "history_id": r.history_id}),
                );
            }
            Err(e) => {
                eprintln!("{}: sync failed: {e:#}", acct.name);
                failed.push(acct.name.clone());
            }
        }
    }
    // Signing keys belong to senders, not to accounts: once a run.
    if let Err(e) = crate::store::check_keys(&store.db, 50) {
        eprintln!("DKIM key check: {e:#}");
    }
    // The people graph follows the index; a no-op when nothing changed.
    let t = std::time::Instant::now();
    if super::graph::refresh(&mut store)? && !a.on("json") {
        println!("graph rebuilt ({:.1}s)", t.elapsed().as_secs_f64());
    }
    if a.on("json") {
        println!(
            "{}",
            pretty(&json!({"synced": reports, "failed": failed, "busy": busy}))
        );
    }
    if !failed.is_empty() {
        bail!(
            "{} account(s) not synced: {}",
            failed.len(),
            failed.join(", ")
        );
    }
    Ok(())
}

/// Seconds after which a sync still holding an account's lock is a fault to report. A first
/// import, which may take hours, is not held to it.
const STUCK: i64 = 3600;

/// Another sync has held the account for `secs`: say so, and whether it is `busy` or `failed`.
fn taken(
    store: &Store,
    account: &str,
    secs: i64,
    busy: &mut Vec<String>,
    failed: &mut Vec<String>,
) -> Result<()> {
    if secs > STUCK && store.state(account)?.full_done {
        let min = secs / 60;
        eprintln!("{account}: another sync has held it for {min} min and looks stuck; not synced");
        failed.push(account.to_string());
    } else {
        eprintln!("{account}: another sync is running, skipped");
        busy.push(account.to_string());
    }
    Ok(())
}

/// An exclusive lock on `sync-<account>.lock` next to the index, held while the file stays
/// open; the file says since when. The inner error: another process holds it, for so many
/// seconds (0 when the file does not say).
fn lock(account: &str) -> Result<std::result::Result<std::fs::File, i64>> {
    use std::io::Write;
    let db = super::db_path();
    let dir = db.parent().unwrap_or(std::path::Path::new("."));
    std::fs::create_dir_all(dir)?;
    let path = dir.join(format!("sync-{account}.lock"));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)?;
    let now = chrono::Utc::now().timestamp();
    match f.try_lock() {
        Ok(()) => {
            f.set_len(0)?;
            write!(f, "{now}")?;
            Ok(Ok(f))
        }
        Err(std::fs::TryLockError::WouldBlock) => {
            let since = std::fs::read_to_string(&path)?.trim().parse();
            Ok(Err(since.map_or(0, |t: i64| now - t)))
        }
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

fn search(a: &Args) -> Result<()> {
    let hits = super::search_at(
        &super::db_path(),
        &a.words(0, "query")?,
        a.val("account"),
        a.num("limit", 10)?,
    )?;
    if a.on("json") {
        println!("{}", pretty(&Value::Array(hits)));
        return Ok(());
    }
    if hits.is_empty() {
        println!("No messages found.");
    }
    for h in &hits {
        println!(
            "{}  {:4} {}  {}\n    {}\n    from {}  [{}]\n    {}",
            s(h, "date"),
            s(h, "account"),
            s(h, "id"),
            s(h, "thread_id"),
            s(h, "subject"),
            s(h, "from"),
            h["labels"].as_array().map_or(String::new(), |l| {
                l.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" ")
            }),
            s(h, "snippet").replace('\n', " ")
        );
    }
    Ok(())
}

fn attachment(a: &Args) -> Result<()> {
    let n = |k: &str| a.val(k).map(|_| a.num(k, 0)).transpose();
    let o = crate::attach::run(
        a.arg(0, "message id")?,
        n("index")?,
        a.val("name"),
        a.val("account"),
        a.val("out").map(std::path::Path::new),
        a.on("full"),
    )?;
    println!("{}", pretty(&o.info));
    Ok(())
}

fn thread(a: &Args) -> Result<()> {
    let store = Store::open(&super::db_path())?;
    let t = store.thread(a.arg(0, "thread or message id")?, a.val("account"))?;
    if a.on("json") {
        println!("{}", pretty(&t));
        return Ok(());
    }
    println!("{}  thread {}", s(&t, "account"), s(&t, "thread_id"));
    for m in t["messages"].as_array().into_iter().flatten() {
        println!(
            "\n── {}  {}\nFrom: {}\nTo: {}\nSubject: {}\n\n{}",
            s(m, "date"),
            s(m, "id"),
            s(m, "from"),
            s(m, "to"),
            s(m, "subject"),
            s(m, "body")
        );
    }
    Ok(())
}

/// The index with its people graph current.
pub(crate) fn graph_store() -> Result<Store> {
    let mut store = Store::open(&super::db_path())?;
    super::graph::refresh(&mut store)?;
    Ok(store)
}

pub(crate) fn who(v: &Value) -> String {
    let (name, email) = (s(v, "name"), s(v, "email"));
    if name.is_empty() || name == email {
        email.to_string()
    } else {
        format!("{name} <{email}>")
    }
}

fn graph_cmd(a: &Args) -> Result<()> {
    let store = graph_store()?;
    let (email, name) = super::graph::resolve(&store.db, &a.words(0, "person")?)?;
    let rows = super::graph::neighbors(&store.db, &email, a.num("limit", 20)?)?;
    if a.on("json") {
        println!(
            "{}",
            pretty(&json!({"email": email, "name": name, "neighbors": rows}))
        );
        return Ok(());
    }
    println!("{}", who(&json!({"email": email, "name": name})));
    println!("{:>6} {:>6}  {:16}  who", "to", "from", "last");
    for r in &rows {
        println!(
            "{:>6} {:>6}  {:16}  {}",
            r["wrote_to_them"].as_i64().unwrap_or(0),
            r["they_wrote"].as_i64().unwrap_or(0),
            s(r, "last"),
            who(r) + if r["you"] == true { "  (you)" } else { "" }
        );
    }
    Ok(())
}

fn path_cmd(a: &Args) -> Result<()> {
    let store = graph_store()?;
    let (from, to) = match a.pos.len() {
        0 => bail!("path needs a person: `solomail path B` (from you) or `solomail path A B`"),
        1 => (None, super::graph::resolve(&store.db, &a.pos[0])?.0),
        _ => (
            Some(super::graph::resolve(&store.db, &a.pos[0])?.0),
            super::graph::resolve(&store.db, &a.pos[1])?.0,
        ),
    };
    let p = super::graph::path(&store.db, from.as_deref(), &to, a.num("limit", 4)?)?;
    if a.on("json") {
        println!("{}", pretty(&p));
        return Ok(());
    }
    if p["found"] != true {
        println!("No chain to {to} within {} hops.", p["max_hops"]);
        return Ok(());
    }
    let people = p["people"].as_array().cloned().unwrap_or_default();
    for (i, person) in people.iter().enumerate() {
        let you = if person["you"] == true { "  (you)" } else { "" };
        println!("{}{}", who(person), you);
        if let Some(h) = p["hops"].get(i) {
            let v = &h["via"];
            println!(
                "   │ {} msgs, last {} {}  {}  \"{}\"",
                v["messages"],
                s(v, "date"),
                s(v, "account"),
                s(v, "id"),
                s(v, "subject")
            );
        }
    }
    Ok(())
}

fn intro_cmd(a: &Args) -> Result<()> {
    let store = graph_store()?;
    let (email, _) = super::graph::resolve(&store.db, &a.words(0, "person")?)?;
    let v = super::graph::intro(&store.db, &email)?;
    if a.on("json") {
        println!("{}", pretty(&v));
        return Ok(());
    }
    let m = &v["message"];
    println!(
        "{}\nfirst seen {}: {}\n  {} {}  \"{}\"",
        who(&v),
        s(&v, "first_seen"),
        s(&v, "how"),
        s(m, "account"),
        s(m, "id"),
        s(m, "subject")
    );
    for o in v["others_on_it"].as_array().into_iter().flatten() {
        println!("  {:4} {}", s(o, "role"), who(o));
    }
    Ok(())
}

fn people(a: &Args) -> Result<()> {
    let store = Store::open(&super::db_path())?;
    let filter = (!a.pos.is_empty()).then(|| a.pos.join(" "));
    let rows = store.people(a.val("account"), filter.as_deref(), a.num("limit", 30)?)?;
    if a.on("json") {
        println!("{}", pretty(&Value::Array(rows)));
        return Ok(());
    }
    println!("{:>5} {:>5} {:>5}  {:16}  who", "both", "in", "out", "last");
    for r in &rows {
        let name = s(r, "name");
        let who = if name.is_empty() {
            s(r, "email").to_string()
        } else {
            format!("{name} <{}>", s(r, "email"))
        };
        println!(
            "{:>5} {:>5} {:>5}  {:16}  {who}",
            r["two_way_threads"].as_i64().unwrap_or(0),
            r["wrote"].as_i64().unwrap_or(0),
            r["got"].as_i64().unwrap_or(0),
            s(r, "last")
        );
    }
    Ok(())
}

fn status(a: &Args) -> Result<()> {
    let store = Store::open(&super::db_path())?;
    let indexed = store.stats()?;
    let mut rows = Vec::new();
    for acct in super::accounts()? {
        let token = match (&acct.imap, &acct.mailroom) {
            (Some(_), _) => crate::imap::password(&acct.name)?.is_some(),
            (_, Some(_)) => crate::mailroom::key(&acct.name)?.is_some(),
            _ => google::keychain_get(&acct.name)?.is_some(),
        };
        let idx = indexed
            .iter()
            .find(|r| r["account"] == acct.name.as_str())
            .cloned()
            .unwrap_or(json!({}));
        rows.push(json!({"account": acct.name, "gws": acct.gws_dir, "imap": acct.imap, "mailroom": acct.mailroom, "token": token, "index": idx}));
    }
    if a.on("json") {
        println!("{}", pretty(&Value::Array(rows)));
        return Ok(());
    }
    for r in &rows {
        let i = &r["index"];
        println!(
            "{:6} token:{:3}  {:28} {:>7} msgs  queued {}  synced {}",
            s(r, "account"),
            if r["token"] == true { "yes" } else { "no" },
            s(i, "email"),
            i["messages"].as_i64().unwrap_or(0),
            i["pending"].as_i64().unwrap_or(0),
            s(i, "synced_at")
        );
    }
    Ok(())
}
