//! Mail from production monitoring: what is an alert, what state its subject reports, and which
//! alerts nothing has resolved yet.

use std::collections::HashMap;
use std::sync::LazyLock;

use anyhow::Result;
use regex::Regex;
use rusqlite::Connection;

use super::{Item, machine};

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
static ALERT_SUBJECT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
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

/// Words in the mailbox a monitoring service sends its alerts from.
const MONITOR_BOX: &[&str] = &[
    "alert", "alarm", "monitor", "incident", "uptime", "oncall", "on-call", "pager", "status",
];

/// A monitor's own sending address, not a person who works at its vendor (ann@datadoghq.com):
/// a host that only sends alerts, or a mailbox named for them or for the service.
pub(super) fn monitor(email: &str) -> bool {
    let email = email.to_ascii_lowercase();
    let (user, host) = email.rsplit_once('@').unwrap_or(("", &email));
    is_alert(&email, "")
        && (["sns.amazonaws.com", "cloudwatch", "alertmanager"]
            .iter()
            .any(|h| host.contains(h))
            || MONITOR_BOX.iter().any(|w| user.contains(w))
            || (user.len() > 3 && host.contains(user)))
}

pub const ALERTS: (&str, &str) = (
    "alerts",
    "production alerts that are resolved: archive; never unsubscribe",
);

/// A family of alerts that sends a recovery, and how its subjects say which state they report.
struct Family {
    /// Only subjects with this in them are of the family.
    about: Regex,
    /// The words of the state: group `bad` when it fires, `good` when it is over, `verb` when a
    /// verb says it ("is down").
    state: Regex,
    /// The words of the recovery are a state nobody writes by chance: it needs no alarm before
    /// it to count. "is up" is not one.
    sure: bool,
}

/// CloudWatch and bracketed tags, webhooks, and what goes down and comes back.
static FAMILIES: LazyLock<[Family; 3]> = LazyLock::new(|| {
    let re = |r: &str| Regex::new(&format!("(?i){r}")).expect("static regex");
    [
        Family {
            about: re(""),
            state: re(
                r#"(?P<bad>\b(alarm|insufficient_data)\s*:\s*"|\[(firing|alerting|triggered)\b[^\]]*\])|(?P<good>\bok\s*:\s*"|\[(resolved|ok|recovered)\b[^\]]*\])"#,
            ),
            sure: true,
        },
        Family {
            about: re(r"\bwebhooks?\b"),
            state: re(
                r"\b(?P<verb>(is|are|has|have)\s+(been\s+)?)?((?P<bad>fail|failing|failed|failures?|errors?|disabled|issues?|problems?)|(?P<good>recovered|restored|resumed))\b",
            ),
            sure: true,
        },
        Family {
            about: re(""),
            state: re(
                r"\b(?P<verb>(is|are|went|gone|came|come)\s+)?(now\s+)?(back\s+)?((?P<bad>down|offline)|(?P<good>up|online))\b",
            ),
            sure: false,
        },
    ]
});

/// What a bracket may hold besides its state and is no name: how many fire and are resolved
/// ("[FIRING:2]", Grafana's "[FIRING:1, RESOLVED:2]").
static COUNTS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^([\s:,;/#()]|\d+\b|\b(firing|alerting|triggered|resolved|recovered|ok)\b)*$")
        .expect("static regex")
});

/// "Error rate is up" gives a direction, and up may be the bad one: a quantity right before
/// "up" or "down", or with only its "of ..." between.
static QUANTITY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(rates?|errors?|exceptions?|failures?|crashes|timeouts?|latency|usage|utili[sz]ation|traffic|load|cpu|memory|requests?|volume|times?|counts?|size|length|depth|costs?|spend|spending|throughput|[45]xx)(\s*$|\s*[(\[:,]|\s+(of|for|on|in|at|from|to|across)\b)",
    )
    .expect("static regex")
});

/// An alert's state and its own name: the subject without the words of the state, so an alarm
/// and its recovery share a name and two alarms of one sender do not.
struct Alarm {
    family: usize,
    recovered: bool,
    /// A recovery that counts without its alarm.
    sure: bool,
    name: String,
}

/// Whether a word between these two is a part of a longer name: "online-shop", "sign-up",
/// "up.example.com".
fn inside_a_name(before: &str, after: &str) -> bool {
    let joins = |c: char| "-_/@.".contains(c);
    let next = after.strip_prefix(joins);
    before.ends_with(joins) || next.is_some_and(|n| n.starts_with(char::is_alphanumeric))
}

/// None for an alert that names no state it could come back from (a new sign-in, a failed
/// backup, a rate that is up).
fn alarm(subject: &str) -> Option<Alarm> {
    FAMILIES.iter().enumerate().find_map(|(family, f)| {
        if !f.about.is_match(subject) {
            return None;
        }
        // a monitor's own name may hold such a word too ("Monitor is UP: online shop"): the one
        // a verb says is the state, then one that stands alone ("DOWN | shop"), then the last
        let states = f.state.captures_iter(subject).filter_map(|c| {
            let m = c.get(0)?;
            let (before, after) = (&subject[..m.start()], &subject[m.end()..]);
            if m.as_str().ends_with(char::is_alphanumeric) && inside_a_name(before, after) {
                return None;
            }
            let edge = |c: Option<char>| c.is_none_or(|c| !c.is_alphanumeric());
            let alone = edge(before.trim_end().chars().next_back())
                && edge(after.trim_start().chars().next());
            let strength = 2 * u8::from(c.name("verb").is_some()) + u8::from(alone);
            Some((strength, c.name("good").is_some(), m))
        });
        let states: Vec<_> = states.collect();
        let &(_, recovered, m) = states.iter().max_by_key(|(strength, ..)| *strength)?;
        let (before, after) = (&subject[..m.start()], &subject[m.end()..]);
        let up_down = m.as_str().to_ascii_lowercase();
        if (up_down.ends_with("up") || up_down.ends_with("down")) && QUANTITY.is_match(before) {
            return None;
        }
        // "[FIRING: api] Outage" and "[RESOLVED: database] Outage" are two alarms
        let bracket = m.as_str().strip_prefix('[').unwrap_or("");
        let said = bracket
            .trim_end_matches(']')
            .trim_start_matches(char::is_alphabetic);
        let said = if COUNTS.is_match(said) { "" } else { said };
        let said = said.trim_matches(|c: char| !c.is_alphanumeric());
        let name = format!("{before} {said} {after}").to_lowercase();
        Some(Alarm {
            family,
            recovered,
            sure: f.sure && states.iter().all(|(_, good, _)| *good),
            name: name.split_whitespace().collect::<Vec<_>>().join(" "),
        })
    })
}

/// Mark the alerts, and those of them nothing has resolved yet: an alarm with no later recovery
/// of the same name from the same sender, anywhere in the index (the recovery may be archived
/// already), and every alert of a family that sends none. The latter wait for the owner's hand
/// (decided 2026-12-24).
pub(super) fn mark(db: &Connection, items: &mut [Item], who: &crate::rank::Who) -> Result<()> {
    for it in items.iter_mut() {
        // a vendor's address with no sign of a machine is a person there (ann@datadoghq.com)
        it.alert = is_alert("", &it.subject)
            || monitor(&it.email)
            || is_alert(&it.email, "")
                && !who.contacts.contains(&it.email)
                && machine(&it.email, &it.labels, who.bulk.contains(&it.email));
    }
    let mut st = db.prepare(
        "SELECT m.subject, m.date_ms FROM addrs a JOIN messages m ON m.rowid = a.msg \
         WHERE a.email = ?1 AND a.role = 'from' AND m.account = ?2",
    )?;
    let mut mail: HashMap<(String, String), Vec<(Alarm, i64)>> = HashMap::new();
    for it in items.iter_mut().filter(|i| i.alert) {
        let Some(own) = alarm(&it.subject) else {
            it.open_alert = true;
            continue;
        };
        if own.recovered && own.sure {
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
                && if a.recovered {
                    *t >= it.date_ms
                } else {
                    *t <= it.date_ms
                }
        });
    }
    Ok(())
}
