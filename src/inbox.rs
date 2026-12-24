//! `solomail` with no command: what matters in the inbox now, and a plan for
//! the rest. Offline, from the index and its graph.
//!
//! A message matters when it comes from someone you write to, sits in a thread
//! you answered, or Gmail marks it important; promotions, social, forums and
//! robot senders count against it. With the decision model's verdict
//! (`--judge`), that verdict counts most. What does not matter is grouped
//! (promotions, social, notifications, production alerts, old inbox mail, senders to unsubscribe
//! from), each group with the action it suggests. The plan is saved under an id made from its
//! content, and `solomail apply GROUP --plan ID --yes` does what that view showed, nothing
//! newer, less the letters that have since left the inbox or come to matter.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

use crate::store::iso;

const ROBOT: &[&str] = &[
    "noreply",
    "no-reply",
    "donotreply",
    "do-not-reply",
    "notification",
    "mailer-daemon",
    "bounce",
    "newsletter",
    "news@",
    "info@",
    "hello@",
    "marketing",
    "updates@",
];

/// Hosts that send only monitoring mail: every message from them is a production alert.
const ALERT_HOSTS: &[&str] = &[
    "sns.amazonaws.com",
    "cloudwatch",
    "pagerduty.com",
    "opsgenie",
    "sentry.io",
    "uptimerobot.com",
    "betteruptime.com",
    "betterstack.com",
    "healthchecks.io",
    "cronitor.io",
    "datadoghq.com",
    "grafana.net",
    "honeybadger.io",
    "rollbar.com",
    "bugsnag.com",
    "alertmanager",
];

/// Subjects of production alerts from any sender: CloudWatch's ALARM:/OK:/INSUFFICIENT_DATA:,
/// Alertmanager's [FIRING]/[RESOLVED], a failing webhook (Stripe), a monitor that went down,
/// an integration, sync or backup that warns or fails, a certificate about to expire, a site
/// unavailable (5xx), a device or service gone offline, a [ALERT]/[WARNING] tag, a security
/// alert, new sign-in or unrecognised device, a spend or usage threshold, an 'Error on <site>
/// (Live)' notice, a health alert or a rise in failed requests.
static ALERT_SUBJECT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(
        r#"(?i)^\s*(\[[^\]]*\]\s*)?(alarm|ok|insufficient_data)\s*:\s*"|\[(firing|resolved)\b|\bwebhooks?\b.{0,60}\b(fail|failing|failed|failures?|errors?|disabled)\b|\b(fail|failing|failed|failures?|errors?)\b.{0,60}\bwebhooks?\b|\b(monitor|site|service|endpoint|server|website)\b.{0,40}\b(is|went|are)\s+(down|up|back up)\b|\b(integration|connector|sync|pipeline|backup|certificate|ssl)\b.{0,40}\b(warning|failed|failing|failure|error|disconnected|expired|expiring|expires)\b|\bwebhooks?\b.{0,60}\b(issues?|problems?|recovered|restored|resumed)\b|\b(unavailable|unreachable|offline|is down)\b.{0,30}\b5\d\d\b|\b(site|website|service|server|app|api)\b.{0,30}\b(is |was |became )?(unavailable|unreachable)\b|^\s*\[(alert|warning|critical|error|incident)\]|\b(went|is|are|gone|now) offline\b|:\s*offline\s*$|\bsecurity alert\b|\bnew sign-?in\b|\bsign-?in attempt\b|\bnew login\b|\b(spend|spending|usage|billing|budget|cost)\s+(alert|limit|threshold)\b|\bnotification threshold\b|\bthreshold (reached|exceeded|crossed)\b|^\s*error on\b|\berror on\b.{1,80}\((live|production|prod|staging)\)|\bunrecogni[sz]ed (device|login|sign-?in|access)\b|\bhealth (alert|check failed)\b|\bincrease in (failed|errors?|error rate)\b"#,
    )
    .expect("static regex")
});

/// Mail from production monitoring: never a candidate for unsubscribing, whatever its volume
/// or how much of it stays unread (silencing it silences the alarm). Archived once resolved
/// (`Item::open_alert`).
pub fn is_alert(email: &str, subject: &str) -> bool {
    let email = email.to_ascii_lowercase();
    let host = email.rsplit('@').next().unwrap_or("");
    ALERT_HOSTS.iter().any(|h| host.contains(h)) || ALERT_SUBJECT.is_match(subject)
}

pub const ALERTS: (&str, &str) = (
    "alerts",
    "production alerts that are resolved: archive; never unsubscribe",
);

/// How the families of alerts that send a recovery say so: the alarm's words, the recovery's,
/// and whether the recovery's words are a state nobody writes by chance. CloudWatch and the
/// bracketed tags are; "is up" is not ("error rate is up"), so it needs its alarm to count.
static RECOVERIES: std::sync::LazyLock<[(regex::Regex, regex::Regex, bool); 2]> =
    std::sync::LazyLock::new(|| {
        let re = |r: &str| regex::Regex::new(&format!("(?i){r}")).expect("static regex");
        [
            (
                re(
                    r#"\b(alarm|insufficient_data)\s*:\s*"|\[(firing|alerting|triggered)\b[^\]]*\]"#,
                ),
                re(r#"\bok\s*:\s*"|\[(resolved|ok|recovered)\b[^\]]*\]"#),
                true,
            ),
            (
                re(r"\b((is|are|went|gone)\s+)?(now\s+)?(down|offline)\b"),
                re(r"\b((is|are|went|came)\s+)?(now\s+)?(back\s+)?(up|online)\b"),
                false,
            ),
        ]
    });

/// An alert's state and its own name: the subject without the words of the state, so an alarm
/// and its recovery share a name and two alarms of one sender do not.
#[derive(PartialEq, Eq)]
struct Alarm {
    family: usize,
    recovered: bool,
    name: String,
}

/// None for an alert of a family that sends no recovery (a new sign-in, a failed backup).
fn alarm(subject: &str) -> Option<Alarm> {
    RECOVERIES
        .iter()
        .enumerate()
        .find_map(|(family, (firing, back, _))| {
            let (recovered, m) = match firing.find_iter(subject).last() {
                Some(m) => (false, m),
                None => (true, back.find_iter(subject).last()?),
            };
            let name = format!("{} {}", &subject[..m.start()], &subject[m.end()..]).to_lowercase();
            let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
            Some(Alarm {
                family,
                recovered,
                name,
            })
        })
}

/// Mark the alerts nothing has resolved yet: an alarm with no later recovery of the same name
/// from the same sender, anywhere in the index (the recovery may be archived already), and
/// every alert of a family that sends none. The latter wait for the owner's hand (decided
/// 2026-12-24).
fn mark_open(db: &Connection, items: &mut [Item]) -> Result<()> {
    let mut st = db.prepare(
        "SELECT m.subject, m.date_ms FROM addrs a JOIN messages m ON m.rowid = a.msg \
         WHERE a.email = ?1 AND a.role = 'from' AND m.account = ?2",
    )?;
    let mut mail: HashMap<(String, String), Vec<(Alarm, i64)>> = HashMap::new();
    for it in items.iter_mut().filter(|i| is_alert(&i.email, &i.subject)) {
        let Some(own) = alarm(&it.subject) else {
            it.open_alert = true;
            continue;
        };
        if own.recovered && RECOVERIES[own.family].2 {
            continue;
        }
        let key = (it.email.clone(), it.account.clone());
        if !mail.contains_key(&key) {
            let theirs = st
                .query_map([&key.0, &key.1], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let theirs = theirs.iter().filter_map(|(s, t)| Some((alarm(s)?, *t)));
            mail.insert(key.clone(), theirs.collect());
        }
        // the other half: a recovery after its alarm, or the alarm before its recovery
        it.open_alert = !mail[&key].iter().any(|(a, t)| {
            a.family == own.family
                && a.name == own.name
                && a.recovered != own.recovered
                && (*t >= it.date_ms) == a.recovered
        });
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct Item {
    pub account: String,
    pub id: String,
    pub thread: String,
    pub date_ms: i64,
    pub email: String,
    pub from: String,
    pub subject: String,
    pub labels: Vec<String>,
    pub score: i32,
    pub why: Vec<String>,
    pub verdict: Option<(String, f64)>,
    /// The model's importance, 0 to 4.
    pub importance: Option<f64>,
    /// Carries a label from `[inbox] important`: never suggested for the trash.
    pub protected: bool,
    /// From a person, and the owner has sent nothing in this thread since: waits for a reply.
    pub waiting: bool,
    /// colleague | known | bulk | stranger, and to | cc | list (rank.rs).
    pub kind: &'static str,
    pub addressed: &'static str,
    /// "Jane Doe via Bitbucket": a person behind a notifier, for display (still tier 5).
    pub via: Option<String>,
    /// 1 colleague to the owner ... 5 machine mail (rank.rs); lower comes first.
    pub tier: u8,
    /// Counted as bulk by volume alone: no letter of this sender had its headers read yet, so it
    /// may be a person. `keep` names these senders.
    pub headers_unread: bool,
    /// A production alert that is still firing, as far as the mail says (`mark_open`): it stays
    /// in the inbox, in no group of the plan, and outside `keep`'s cap.
    pub open_alert: bool,
    /// When the owner last wrote in its thread.
    pub replied: Option<i64>,
}

impl Item {
    pub(crate) fn json(&self) -> Value {
        json!({"account": self.account, "id": self.id, "date": iso(self.date_ms),
               "date_iso": crate::store::rfc3339(self.date_ms), "date_ms": self.date_ms, "from": self.from,
               "subject": self.subject, "score": self.score, "why": self.why,
               "kind": self.kind, "addressed": self.addressed, "tier": self.tier, "via": self.via,
               "alert": is_alert(&self.email, &self.subject),
               "verdict": self.verdict.as_ref().map(|(a, p)| json!({"action": a, "p": p}))})
    }
}

fn set(db: &Connection, sql: &str) -> Result<HashSet<String>> {
    let mut st = db.prepare(sql)?;
    Ok(st
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

/// Inbox messages from `since_ms` on (or older than `before_ms`), scored.
fn label_names(db: &Connection) -> Result<HashMap<(String, String), String>> {
    let mut st = db.prepare("SELECT account, id, name FROM labels")?;
    Ok(st
        .query_map([], |r| Ok(((r.get(0)?, r.get(1)?), r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?)
}

fn under(name: &str, roots: &[String]) -> bool {
    roots.iter().any(|r| {
        name.eq_ignore_ascii_case(r)
            || name
                .to_lowercase()
                .starts_with(&format!("{}/", r.to_lowercase()))
    })
}

pub fn items(db: &Connection, since_ms: i64, before_ms: i64) -> Result<Vec<Item>> {
    let cfg = crate::inbox_config();
    let rules = crate::rules::load()?;
    let w = &rules.weights;
    let names = label_names(db)?;
    let contacts = set(
        db,
        "SELECT e.dst FROM edges e JOIN own o ON o.email = e.src",
    )?;
    let sent = last_sent(db)?;
    let who = crate::rank::Who::load(db)?;
    let mut st = db.prepare(
        "SELECT m.account, m.id, m.thread_id, m.date_ms, ifnull(a.email, ''), m.from_addr, m.subject,
                m.labels, v.action, v.p, v.importance
         FROM messages m
         LEFT JOIN addrs a ON a.msg = m.rowid AND a.role = 'from'
         LEFT JOIN verdicts v ON v.account = m.account AND v.id = m.id
         WHERE m.labels LIKE '% INBOX %' AND m.labels NOT LIKE '% SENT %'
           AND m.date_ms >= ?1 AND m.date_ms < ?2
         ORDER BY m.date_ms DESC",
    )?;
    let rows = st.query_map(params![since_ms, before_ms], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, String>(7)?,
            r.get::<_, Option<String>>(8)?,
            r.get::<_, Option<f64>>(9)?,
            r.get::<_, Option<f64>>(10)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (account, id, thread, date_ms, email, from, subject, labels, action, p, importance) =
            row?;
        if who.own.contains(&email) {
            continue;
        }
        let labels: Vec<String> = labels.split_whitespace().map(String::from).collect();
        let has = |l: &str| labels.iter().any(|x| x == l);
        let mut score = 0;
        let mut why = Vec::new();
        if contacts.contains(&email) {
            score += w.contact;
            why.push("you write to them".into());
        }
        if cfg.ignored(&email) {
            score += w.ignored;
            why.push("ignored sender".into());
        }
        let replied = sent.get(&format!("{account} {thread}")).copied();
        if replied.is_some() {
            score += w.answered;
            why.push("a thread you answered".into());
        }
        let mine: Vec<&crate::rules::Rule> = rules.matching(&account, &email, &subject).collect();
        let base = waits(
            machine(&email, &labels, who.bulk.contains(&email)),
            cfg.ignored(&email),
            action.as_deref(),
            replied,
            date_ms,
        );
        let waiting = crate::rules::waits(&mine, base, replied, date_ms);
        for r in &mine {
            score += r.score;
            why.push(r.why.clone());
        }
        if waiting {
            score += w.waiting;
            why.push("waits for your reply".into());
        }
        if has("IMPORTANT") {
            score += w.gmail_important;
            why.push("Gmail: important".into());
        }
        let user: Vec<&String> = labels
            .iter()
            .filter_map(|l| names.get(&(account.clone(), l.clone())))
            .collect();
        let protected = user.iter().any(|n| under(n, &cfg.important));
        if protected {
            score += w.important_label;
            why.push("an important label".into());
        }
        if user.iter().any(|n| under(n, &cfg.noise)) {
            score += w.noise_label;
            why.push("a noise label".into());
        }
        if has("STARRED") {
            score += w.starred;
            why.push("starred".into());
        }
        if crate::rank::promotional(&labels) {
            score += w.promotions;
            why.push("promotions/social/forums".into());
        } else if has("CATEGORY_UPDATES") {
            score += w.updates;
            why.push("updates".into());
        }
        if robot_address(&email) {
            score += w.robot;
            why.push("automated sender".into());
        }
        // The model's importance (0 to 4) says more than its action: a security
        // alert is "archive" and still matters. "archive" itself is neutral.
        if let (Some(a), Some(p)) = (&action, p) {
            let w = match a.as_str() {
                "reply" => w.model_reply,
                "read" => w.model_read,
                "unsubscribe" | "trash" => w.model_drop,
                _ => 0,
            };
            score += if p >= 0.6 { w } else { w / 2 };
            why.push("decision model".into());
        }
        match importance {
            Some(i) if i >= 2.5 => score += w.importance_high,
            Some(i) if i >= 2.0 => score += w.importance_mid,
            Some(i) if i < 1.5 => score += w.importance_low,
            _ => {}
        }
        let (to, cc, list) = crate::rank::recipients(db, &account, &id)?;
        let name = crate::parse::addresses(&from)
            .into_iter()
            .next()
            .map(|a| a.name)
            .unwrap_or_default();
        let rank = who.rank(&crate::rank::Msg {
            account: &account,
            email: &email,
            name: &name,
            subject: &subject,
            labels: &labels,
            to,
            cc,
            list,
        });
        out.push(Item {
            headers_unread: who.unread.contains(&email),
            open_alert: false, // mark_open below, which sees them all
            via: rank.via.map(|(s, p)| format!("{p} via {s}")),
            kind: rank.kind,
            addressed: rank.addressed,
            tier: mine.iter().rev().find_map(|r| r.tier).unwrap_or(rank.tier),
            account,
            id,
            thread: thread.clone(),
            date_ms,
            email,
            from,
            subject,
            labels,
            score,
            why,
            verdict: action.zip(p),
            importance,
            protected,
            waiting,
            replied,
        });
    }
    mark_open(db, &mut out)?;
    mask_subjects(&mut out);
    Ok(out)
}

/// Codes and login links leave the subjects once nothing needs the raw text any more, so the
/// view, the saved plan and the `keep` report show what a search hit shows (secrets::mask).
fn mask_subjects(items: &mut [Item]) {
    let (now, reveal) = (
        chrono::Utc::now().timestamp_millis(),
        crate::secrets::reveal_minutes(),
    );
    for it in items {
        it.subject = crate::secrets::mask(&it.subject, it.date_ms, now, reveal).into_owned();
    }
}

/// What a sender's own letters say about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sender {
    /// A colleague, or every letter whose headers were read is plain mail.
    Person,
    /// A robot address, list headers, or a Gmail category of machine mail.
    Machine,
    /// No sign either way: no letter of theirs had its headers read yet.
    Unread,
}

/// The one test of whether a frequent sender is a person: writing often and never being
/// answered by mail does not make a landlord a newsletter. Anything that treats senders as
/// bulk or offers to unsubscribe from them asks here.
pub struct Senders<'a> {
    db: &'a Connection,
    domains: HashSet<String>,
    robots: HashSet<String>,
}

impl<'a> Senders<'a> {
    pub fn load(db: &'a Connection) -> Result<Self> {
        Ok(Self {
            db,
            domains: crate::rank::own_domains(db)?.into_values().collect(),
            robots: set(db, "SELECT email FROM kinds WHERE kind = 'robot'")?,
        })
    }

    pub fn of(&self, email: &str) -> Result<Sender> {
        if robot_address(email)
            || crate::rank::notifier(email).is_some()
            || self.robots.contains(email)
        {
            return Ok(Sender::Machine);
        }
        if self.domains.contains(crate::rank::domain(email)) {
            return Ok(Sender::Person);
        }
        // both stop at the first letter that answers
        let (machine, read): (bool, bool) = self
            .db
            .prepare_cached(
                "WITH theirs AS NOT MATERIALIZED (SELECT m.account, m.id, m.labels FROM addrs a \
                                 JOIN messages m ON m.rowid = a.msg \
                                 WHERE a.email = ?1 AND a.role = 'from') \
                 SELECT EXISTS (SELECT 1 FROM theirs t LEFT JOIN lists l \
                                  ON l.account = t.account AND l.id = t.id \
                                WHERE l.is_list OR t.labels LIKE '% CATEGORY_PROMOTIONS %' \
                                  OR t.labels LIKE '% CATEGORY_SOCIAL %' \
                                  OR t.labels LIKE '% CATEGORY_FORUMS %' \
                                  OR t.labels LIKE '% CATEGORY_UPDATES %'), \
                        EXISTS (SELECT 1 FROM theirs t JOIN lists l \
                                  ON l.account = t.account AND l.id = t.id)",
            )?
            .query_row([email], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(match (machine, read) {
            (true, _) => Sender::Machine,
            (_, true) => Sender::Person,
            _ => Sender::Unread,
        })
    }
}

/// Senders that write in bulk: 5+ messages, never one from the owner to them and not shown to
/// be a person, or the decision model called them a robot. Newsletters without a Gmail
/// category land here. The second set is the part of them that is bulk by volume alone, with
/// no header read yet to say more.
pub fn bulk_senders(db: &Connection) -> Result<(HashSet<String>, HashSet<String>)> {
    let senders = Senders::load(db)?;
    let (mut bulk, mut unread) = (senders.robots.clone(), HashSet::new());
    for email in set(
        db,
        "SELECT a.email FROM addrs a WHERE a.role = 'from' GROUP BY a.email HAVING count(*) >= 5 \
           AND a.email NOT IN (SELECT e.dst FROM edges e JOIN own o ON o.email = e.src)",
    )? {
        match senders.of(&email)? {
            Sender::Person => continue,
            Sender::Unread => unread.insert(email.clone()),
            Sender::Machine => false,
        };
        bulk.insert(email);
    }
    Ok((bulk, unread))
}

/// Senders whose mail the plan offers to unsubscribe from, never a person.
fn unsubscribe_set(db: &Connection) -> Result<HashSet<String>> {
    let senders = Senders::load(db)?;
    let mut out = HashSet::new();
    for c in crate::act::unsubscribe_candidates(db, 90, 200)? {
        if let Some(email) = c["email"].as_str()
            && senders.of(email)? != Sender::Person
        {
            out.insert(email.to_string());
        }
    }
    Ok(out)
}

/// A robot or role address (noreply@, notifications@, info@, ...).
pub fn robot_address(email: &str) -> bool {
    ROBOT.iter().any(|r| email.contains(r))
}

/// Mail from a machine (a robot address, a monitor, a bulk sender or a Gmail category), which never
/// waits for a reply.
pub fn machine(email: &str, labels: &[String], bulk: bool) -> bool {
    bulk || robot_address(email)
        || crate::rank::notifier(email).is_some()
        || is_alert(email, "")
        || labels.iter().any(|l| {
            matches!(
                l.as_str(),
                "CATEGORY_PROMOTIONS" | "CATEGORY_SOCIAL" | "CATEGORY_FORUMS" | "CATEGORY_UPDATES"
            )
        })
}

/// The one rule for mail that waits for the owner's reply (the inbox view and every read use
/// it): from a person, not ignored, not a sender the model says to drop, and nothing sent by
/// the owner in its thread since it came.
pub fn waits(
    machine: bool,
    ignored: bool,
    verdict: Option<&str>,
    replied: Option<i64>,
    date_ms: i64,
) -> bool {
    !machine
        && !ignored
        && !matches!(verdict, Some("unsubscribe" | "trash"))
        && replied.is_none_or(|t| t < date_ms)
}

/// When the owner last sent something in each thread, keyed "account thread".
pub fn last_sent(db: &Connection) -> Result<HashMap<String, i64>> {
    let mut st = db.prepare(
        "SELECT account || ' ' || thread_id, max(date_ms) FROM messages \
         WHERE labels LIKE '% SENT %' GROUP BY 1",
    )?;
    let out = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(out)
}

/// Where a message that does not matter goes, and what to do with it.
fn group_of(it: &Item, unsub: &HashSet<String>) -> (&'static str, &'static str) {
    let has = |l: &str| it.labels.iter().any(|x| x == l);
    if is_alert(&it.email, &it.subject) {
        return ALERTS;
    }
    if let Some((a, p)) = &it.verdict {
        let safe = !it.protected && it.importance.unwrap_or(0.0) < 2.0;
        match a.as_str() {
            "trash" if *p >= 0.8 && safe => return ("trash", "move to trash (30 days to undo)"),
            "unsubscribe" if *p >= 0.6 => {
                return ("unsubscribe", "unsubscribe the sender, archive");
            }
            "archive" | "trash" if *p >= 0.6 => return ("notifications", "archive"),
            _ => {}
        }
    }
    if unsub.contains(&it.email) {
        ("unsubscribe", "unsubscribe the sender, archive")
    } else if has("CATEGORY_PROMOTIONS") {
        ("promotions", "archive")
    } else if has("CATEGORY_SOCIAL") || has("CATEGORY_FORUMS") {
        ("social", "archive")
    } else if has("CATEGORY_UPDATES") || robot_address(&it.email) {
        ("notifications", "archive")
    } else {
        ("other", "read when you have time; nothing suggested")
    }
}

/// The owner's rule (2026-12-04): at most `max` messages wait in each inbox, and only ones
/// that need them. What stays, per account: messages under an `[inbox] important` label
/// count like important ones, then the most important by score and date, people's mail before
/// machines', up to `max` conversations. Alerts still firing stay besides, outside the cap, so
/// they push nobody out. Everything else is archived, never trashed: it stays in All Mail and in search.
/// Returns (kept, archived with the group it came from).
/// What stays in the inbox, and what goes with the group it came from.
pub type KeepPlan = (Vec<Item>, Vec<(Item, &'static str)>);

pub fn keep_plan(db: &Connection, max: usize) -> Result<KeepPlan> {
    let important = crate::rules::load()?.weights.important;
    let all = items(db, 0, i64::MAX)?;
    let unsub = unsubscribe_set(db)?;
    let mut by_account: BTreeMap<String, Vec<(Item, &'static str)>> = BTreeMap::new();
    for it in all {
        let g = if it.protected || it.score >= important {
            "important"
        } else {
            group_of(&it, &unsub).0
        };
        by_account
            .entry(it.account.clone())
            .or_default()
            .push((it, g));
    }
    let (mut kept, mut gone) = (Vec::new(), Vec::new());
    for (_, mut list) in by_account {
        // important (or under a protected label), then other people's mail; newest first.
        // A protected label only keeps a message out of the trash: it counts against `max` too.
        let rank = |it: &Item, g: &str| match (it.protected, g) {
            _ if it.open_alert => 3,
            _ if it.waiting && matches!(g, "important" | "other") => 0,
            (_, "important") | (true, "other") => 1,
            (_, "other") => 2,
            _ => 4,
        };
        list.sort_by_cached_key(|(it, g)| {
            (
                rank(it, g),
                it.tier,
                std::cmp::Reverse(it.score),
                std::cmp::Reverse(it.date_ms),
            )
        });
        // the cap counts conversations: a thread's messages stay or go together
        let mut threads: HashSet<String> = HashSet::new();
        for (it, g) in &list {
            if rank(it, g) <= 2 && threads.len() < max {
                threads.insert(it.thread.clone());
            }
        }
        for (it, g) in list {
            if it.open_alert || rank(&it, g) <= 2 && threads.contains(&it.thread) {
                kept.push(it);
            } else {
                gone.push((it, g));
            }
        }
    }
    Ok((kept, gone))
}

/// Mail listed one line per subject: how many, and the newest of them. Newest first, as `items`.
fn by_subject<'a>(items: impl Iterator<Item = &'a Item>) -> Vec<Value> {
    let mut out: Vec<(&Item, usize)> = Vec::new();
    let mut at: HashMap<(&str, &str, &str), usize> = HashMap::new();
    for it in items {
        let key = (it.account.as_str(), it.email.as_str(), it.subject.as_str());
        let i = *at.entry(key).or_insert(out.len());
        match out.get_mut(i) {
            Some((_, n)) => *n += 1,
            None => out.push((it, 1)),
        }
    }
    out.iter()
        .map(|(it, n)| {
            json!({"subject": it.subject, "from": it.from, "account": it.account, "messages": n,
                   "id": it.id, "date": iso(it.date_ms), "date_ms": it.date_ms})
        })
        .collect()
}

/// The newest plan, whoever asked for it.
pub fn plan_path() -> PathBuf {
    crate::db_path().with_file_name("plan.json")
}

/// The plan of one view.
fn plan_file(id: &str) -> PathBuf {
    crate::db_path().with_file_name(format!("plan-{id}.json"))
}

/// Who reads a view. A plan remembers it: a bare `apply` acts on the owner's own view only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reader {
    /// `solomail` in a terminal.
    Owner,
    /// `mail_inbox`, or a script.
    Agent,
}

/// How many older important letters the view lists; it counts them all.
const OLDER: usize = 20;

/// `view_for` the owner at a terminal.
pub fn view(db: &Connection, days: i64, now_ms: i64) -> Result<Value> {
    view_for(db, days, now_ms, Reader::Owner)
}

/// The inbox view and its plan. `days`: how far back counts as new. The groups cover new mail
/// and mail over 30 days old; what waits for a reply is listed whatever its age, and so is
/// important mail that came before `days` (`important_older`, less what waits or is an open
/// alert, which have lists of their own): a letter that matters is never in no list. `plan` is
/// the id under which `apply` finds this very plan again.
pub fn view_for(db: &Connection, days: i64, now_ms: i64, reader: Reader) -> Result<Value> {
    let bar = crate::rules::load()?.weights.important;
    let since = now_ms - days * 86_400_000;
    let old_cut = now_ms - 30 * 86_400_000;
    // one read of the inbox, split by date (items() builds its sender sets each call)
    let all = items(db, 0, i64::MAX)?;
    let (recent, before): (Vec<&Item>, Vec<&Item>) = all.iter().partition(|i| i.date_ms >= since);
    let older: Vec<&Item> = before
        .iter()
        .filter(|i| i.score >= bar && !i.waiting && !i.open_alert)
        .copied()
        .collect();
    let unsub = unsubscribe_set(db)?;

    let mut important = recent.clone();
    important.retain(|i| i.score >= bar);
    important.sort_by(|a, b| {
        a.tier
            .cmp(&b.tier)
            .then(b.score.cmp(&a.score))
            .then(b.date_ms.cmp(&a.date_ms))
    });

    let mut groups: BTreeMap<&str, (&str, Vec<&Item>)> = BTreeMap::new();
    for &it in recent.iter().filter(|i| i.score < bar && !i.open_alert) {
        let (g, action) = group_of(it, &unsub);
        groups.entry(g).or_insert((action, Vec::new())).1.push(it);
    }
    let stale: Vec<&Item> = before
        .into_iter()
        .filter(|i| i.date_ms < old_cut && i.score < bar && !i.open_alert)
        .collect();
    if !stale.is_empty() {
        groups.insert(
            "old",
            (
                "archive: in the inbox for over 30 days, not important",
                stale,
            ),
        );
    }

    let mut out_groups = Vec::new();
    let mut saved = serde_json::Map::new();
    for (name, (action, list)) in &groups {
        let mut senders: HashMap<&str, usize> = HashMap::new();
        for it in list {
            *senders.entry(it.from.as_str()).or_default() += 1;
        }
        let mut top: Vec<(&str, usize)> = senders.into_iter().collect();
        // ties by name, so the same inbox gives the same view
        top.sort_by_key(|a| (std::cmp::Reverse(a.1), a.0));
        top.truncate(4);
        out_groups.push(json!({
            "group": name, "action": action, "messages": list.len(),
            "top_senders": top.iter().map(|(s, n)| json!({"from": s, "messages": n})).collect::<Vec<_>>(),
        }));
        if *name != "other" {
            saved.insert(
                name.to_string(),
                json!({
                    "action": if *name == "trash" { "trash" } else { "archive" },
                    "unsubscribe": *name == "unsubscribe",
                    "picks": list.iter().map(|i| json!({"account": i.account, "id": i.id,
                        "email": i.email, "from": i.from, "subject": i.subject, "date": iso(i.date_ms),
                        "replied": i.replied}))
                        .collect::<Vec<_>>(),
                }),
            );
        }
    }
    let plan = save_plan(days, now_ms, reader, saved)?;

    Ok(json!({
        "days": days,
        "plan": plan,
        "new_in_inbox": recent.len(),
        "important": important.iter().map(|i| i.json()).collect::<Vec<_>>(),
        "important_older": {"messages": older.len(),
            "newest": older.iter().take(OLDER).map(|i| i.json()).collect::<Vec<_>>()},
        "awaiting_reply": all.iter().filter(|i| i.waiting)
            .map(|i| { let mut j = i.json(); j["waiting_hours"] = json!((now_ms - i.date_ms) / 3_600_000); j })
            .collect::<Vec<_>>(),
        "open_alerts": by_subject(all.iter().filter(|i| i.open_alert)),
        "groups": out_groups,
    }))
}

/// Write a plan under its id and as the newest one. The id is a hash of what the plan would do,
/// so two views of the same mail share it, and a plan the owner has read stays his when an
/// agent asks for the same view.
fn save_plan(
    days: i64,
    now_ms: i64,
    reader: Reader,
    groups: serde_json::Map<String, Value>,
) -> Result<String> {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(json!([days, groups]).to_string());
    let id: String = digest[..6].iter().map(|b| format!("{b:02x}")).collect();
    let owner = reader == Reader::Owner || plan(Some(&id)).is_ok_and(|p| p["owner"] == true);
    let plan = json!({"id": id, "owner": owner, "made_at": now_ms, "days": days, "groups": groups});
    let text = serde_json::to_string_pretty(&plan)?;
    drop_old_plans();
    for path in [plan_file(&id), plan_path()] {
        write_whole(&path, &text)?;
    }
    Ok(id)
}

/// Replace a file in one step: a reader sees the old plan or the new one, never half of one.
fn write_whole(path: &std::path::Path, text: &str) -> Result<()> {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_extension(format!("{}-{n}.tmp", std::process::id()));
    std::fs::write(&tmp, text)
        .and_then(|()| std::fs::rename(&tmp, path))
        .with_context(|| format!("writing {}", path.display()))
}

/// `apply` refuses a plan older than a day, so the files of those go. Best effort.
fn drop_old_plans() {
    let day = std::time::Duration::from_secs(86_400);
    let dir = plan_path().with_file_name("");
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let age = e.metadata().and_then(|m| m.modified()).map(|t| t.elapsed());
        let id = name
            .strip_prefix("plan-")
            .and_then(|n| n.strip_suffix(".json"));
        // only names plan_file() gives: the folder may be the owner's own (SOLOMAIL_DB)
        let ours = id.is_some_and(|i| i.len() == 12 && i.chars().all(|c| c.is_ascii_hexdigit()));
        if ours && matches!(age, Ok(Ok(a)) if a > day) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// A saved plan: the one with this id, or the newest when the owner is the one who saw it.
pub fn plan(id: Option<&str>) -> Result<Value> {
    let Some(id) = id else {
        let text = std::fs::read_to_string(plan_path())
            .context("no plan yet: run `solomail` (or `solomail inbox`) first")?;
        let plan: Value = serde_json::from_str(&text)?;
        if plan["owner"] == false {
            bail!(
                "the newest plan ({}, last {} days) came from an agent's view, not yours: name it \
                 with --plan, or run `solomail` again and read the new one",
                plan["id"].as_str().unwrap_or("?"),
                plan["days"]
            );
        }
        return Ok(plan);
    };
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("{id:?} is not a plan id");
    }
    let text = std::fs::read_to_string(plan_file(id))
        .with_context(|| format!("no plan {id} (they are kept for a day): run `solomail` again"))?;
    Ok(serde_json::from_str(&text)?)
}

/// A group of a plan as it may be applied now, and how old the plan is in minutes. Picks that
/// left the inbox since, or are now starred, under an important label or answered, are taken
/// out and counted in `dropped`.
pub fn plan_group(db: &Connection, plan: &Value, group: &str) -> Result<(Value, i64)> {
    let age =
        (chrono::Utc::now().timestamp_millis() - plan["made_at"].as_i64().unwrap_or(0)) / 60_000;
    let mut g = plan["groups"].get(group).cloned().with_context(|| {
        let names: Vec<&str> = plan["groups"]
            .as_object()
            .map(|m| m.keys().map(String::as_str).collect())
            .unwrap_or_default();
        format!(
            "no group {group:?} in the plan; it has: {}",
            names.join(", ")
        )
    })?;
    let (names, important) = (label_names(db)?, crate::inbox_config().important);
    let mut keep = Vec::new();
    let mut dropped = 0;
    for p in g["picks"].as_array().cloned().unwrap_or_default() {
        if still_planned(db, &p, &names, &important)? {
            keep.push(p);
        } else {
            dropped += 1;
        }
    }
    g["picks"] = json!(keep);
    g["dropped"] = json!(dropped);
    Ok((g, age))
}

fn still_planned(
    db: &Connection,
    pick: &Value,
    names: &HashMap<(String, String), String>,
    important: &[String],
) -> Result<bool> {
    let (account, id) = (
        pick["account"].as_str().unwrap_or(""),
        pick["id"].as_str().unwrap_or(""),
    );
    let row: Option<(String, Option<i64>)> = db
        .prepare_cached(
            "SELECT m.labels, (SELECT max(s.date_ms) FROM messages s WHERE s.account = m.account \
                 AND s.thread_id = m.thread_id AND s.labels LIKE '% SENT %') \
             FROM messages m WHERE m.account = ?1 AND m.id = ?2",
        )?
        .query_row([account, id], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let Some((labels, replied)) = row else {
        return Ok(false);
    };
    let has = |l: &str| labels.split_whitespace().any(|x| x == l);
    let protected = labels
        .split_whitespace()
        .filter_map(|l| names.get(&(account.to_string(), l.to_string())))
        .any(|n| under(n, important));
    Ok(has("INBOX")
        && !has("STARRED")
        && !protected
        && replied.unwrap_or(0) <= pick["replied"].as_i64().unwrap_or(0))
}

/// `plan_group` of the owner's newest plan.
pub fn planned(group: &str) -> Result<(Value, i64)> {
    let store = crate::store::Store::open(&crate::db_path())?;
    plan_group(&store.db, &plan(None)?, group)
}
