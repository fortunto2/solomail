//! Who a message is from and how it reached the owner, and the tier that orders mail by both
//! (asked 2026-12-18: colleagues' mail must not sit among alerts).
//!
//! - `kind` of a sender, per account: `colleague` (a person on the account's own domain, not a
//!   free-mail one, not a robot or role address), `known` (someone the owner has written to),
//!   `bulk` (robot or role addresses, monitoring, a decision-model robot, or 5+ messages the
//!   owner never answered, unless their headers show a person: inbox::Senders), else `stranger`.
//! - `addressed` of a message: `to` (an owner address in To), `cc`, or `list` (neither: a
//!   mailing list, an alias or Bcc).
//! - `tier`: 1 colleague to, 2 colleague cc/list, 3 known to, 4 the rest, 5 machine mail
//!   (bulk senders, a List-Unsubscribe/List-Id/Precedence header, promotions, social, forums,
//!   alerts). Lower comes first.
//! - Notifier mail (GitHub, Bitbucket, Google Docs, Jira, ...) is machine mail, tier 5, even
//!   when a person wrote it: the owner reads it in the service, never answers it by mail
//!   (Rustam, 2026-12-18). `via` names the service and the person, for display.
use std::collections::{HashMap, HashSet};

use anyhow::Result;
use rusqlite::{Connection, OptionalExtension};

/// Domains anyone can sign up on: sharing one is not being colleagues.
const FREE_MAIL: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "icloud.com",
    "me.com",
    "mac.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "msn.com",
    "yahoo.com",
    "aol.com",
    "proton.me",
    "protonmail.com",
    "gmx.com",
    "gmx.net",
    "mail.ru",
    "bk.ru",
    "inbox.ru",
    "list.ru",
    "yandex.ru",
    "ya.ru",
    "rambler.ru",
];

pub struct Who {
    pub own: HashSet<String>,
    /// account -> its own domain, when that is not free mail
    domains: HashMap<String, String>,
    /// those the owner has written to
    pub contacts: HashSet<String>,
    robots: HashSet<String>,
    pub bulk: HashSet<String>,
    /// the part of `bulk` counted by volume alone, their headers not read yet
    pub unread: HashSet<String>,
}

pub struct Rank {
    pub kind: &'static str,
    pub addressed: &'static str,
    pub tier: u8,
    /// Mail a person sent through a notifier: the service (GitHub, Google Docs, Jira, ...) and
    /// the person's name, for display only. It stays machine mail (tier 5): the owner reads
    /// these in the service and never answers them by mail (Rustam, 2026-12-18).
    pub via: Option<(&'static str, String)>,
}

/// Services that send mail on behalf of a person, the person's name in the display name:
/// (service, a part of the sender address that identifies it).
const NOTIFIERS: &[(&str, &str)] = &[
    ("GitHub", "@github.com"),
    ("GitLab", "gitlab.com"),
    ("Bitbucket", "bitbucket.org"),
    ("Google Docs", "docs.google.com"),
    ("Google Docs", "drive-shares"),
    ("Google Docs", "comments-noreply@"),
    ("Confluence", "confluence@"),
    ("Jira", "atlassian.net"),
    ("Figma", "figma.com"),
    ("Notion", "notion.so"),
    ("Linear", "linear.app"),
    ("Slack", "slack.com"),
];

/// The service, when `email` is a notifier's sending address.
pub fn notifier(email: &str) -> Option<&'static str> {
    let email = email.to_ascii_lowercase();
    NOTIFIERS
        .iter()
        .find(|(_, part)| email.contains(part))
        .map(|(s, _)| *s)
}

/// A person acting through a notifier: the service and the name, from "Jane Doe (via Google
/// Docs)", "Jane Doe (Jira)" or a GitHub actor. Bots and the service's own name are not people.
pub fn person_via(email: &str, name: &str) -> Option<(&'static str, String)> {
    let service = notifier(email)?;
    let mut n = name.trim().trim_matches(['"', '\'']).to_string();
    for cut in [" (via ", " via ", " (", " ["] {
        if let Some(i) = n.find(cut) {
            n.truncate(i);
        }
    }
    let n = n.trim().to_string();
    let low = n.to_ascii_lowercase();
    let machine_word = [
        "github",
        "gitlab",
        "bitbucket",
        "google",
        "drive",
        "docs",
        "jira",
        "atlassian",
        "confluence",
        "figma",
        "notion",
        "linear",
        "slack",
        "team",
        "support",
        "noreply",
        "no-reply",
        "notification",
        "[bot]",
        "bot",
        "dependabot",
        "renovate",
        "actions",
    ];
    let bot = low.ends_with("[bot]")
        || low.ends_with("-bot")
        || low
            .split(|c: char| !c.is_alphanumeric())
            .any(|w| machine_word.contains(&w))
        || machine_word.iter().any(|w| low == *w)
        // a review service's own agent ("Code Reviewer via Bitbucket"), not a person
        || low.contains("code review");
    (n.chars().any(char::is_alphabetic) && !bot && !n.contains('@')).then_some((service, n))
}

/// Under Gmail's promotions, social or forums tab.
pub(crate) fn promotional(labels: &[String]) -> bool {
    labels.iter().any(|l| {
        matches!(
            l.as_str(),
            "CATEGORY_PROMOTIONS" | "CATEGORY_SOCIAL" | "CATEGORY_FORUMS"
        )
    })
}

pub(crate) fn domain(email: &str) -> &str {
    email.rsplit_once('@').map_or("", |(_, d)| d)
}

/// account -> its own domain, for accounts not on free mail: the people there are colleagues.
pub(crate) fn own_domains(db: &Connection) -> Result<HashMap<String, String>> {
    let mut st = db.prepare("SELECT account, lower(ifnull(email, '')) FROM accounts")?;
    Ok(st
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .filter_map(|r| r.ok())
        .filter_map(|(a, e)| {
            let d = domain(&e).to_string();
            (!d.is_empty() && !FREE_MAIL.contains(&d.as_str())).then_some((a, d))
        })
        .collect())
}

fn set(db: &Connection, sql: &str) -> Result<HashSet<String>> {
    let mut st = db.prepare(sql)?;
    Ok(st
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

impl Who {
    pub fn load(db: &Connection) -> Result<Self> {
        let (bulk, unread) = crate::inbox::bulk_senders(db)?;
        Ok(Who {
            own: set(db, "SELECT email FROM own")?,
            domains: own_domains(db)?,
            contacts: set(
                db,
                "SELECT e.dst FROM edges e JOIN own o ON o.email = e.src",
            )?,
            robots: set(db, "SELECT email FROM kinds WHERE kind = 'robot'")?,
            bulk,
            unread,
        })
    }

    /// colleague | known | bulk | stranger, for mail from `email` into `account`.
    pub fn kind(&self, account: &str, email: &str) -> &'static str {
        if crate::inbox::robot_address(email)
            || notifier(email).is_some()
            || self.robots.contains(email)
            || crate::inbox::is_alert(email, "")
        {
            return "bulk";
        }
        // a colleague who writes often and is rarely answered is still a colleague
        if self
            .domains
            .get(account)
            .is_some_and(|d| domain(email) == d)
        {
            return "colleague";
        }
        if self.contacts.contains(email) {
            "known"
        } else if self.bulk.contains(email) {
            "bulk"
        } else {
            "stranger"
        }
    }

    /// to | cc | list, from the message's recipients.
    pub fn addressed(&self, to: &[String], cc: &[String]) -> &'static str {
        if to.iter().any(|e| self.own.contains(e)) {
            "to"
        } else if cc.iter().any(|e| self.own.contains(e)) {
            "cc"
        } else {
            "list"
        }
    }

    /// The whole rank of one message.
    pub fn rank(&self, m: &Msg) -> Rank {
        let kind = self.kind(m.account, m.email);
        let addressed = self.addressed(&m.to, &m.cc);
        let person = matches!(kind, "colleague" | "known");
        let machine = kind == "bulk"
            || m.list
            || crate::inbox::is_alert(m.email, m.subject)
            || promotional(m.labels)
            || (m.labels.iter().any(|l| l == "CATEGORY_UPDATES") && !person);
        let tier = match (machine, kind, addressed) {
            (true, ..) => 5,
            (_, "colleague", "to") => 1,
            (_, "colleague", _) => 2,
            (_, "known", "to") => 3,
            _ => 4,
        };
        Rank {
            kind: if machine && !person { "bulk" } else { kind },
            addressed,
            tier,
            via: person_via(m.email, m.name),
        }
    }
}

/// What ranking needs of one message.
pub struct Msg<'a> {
    pub account: &'a str,
    pub email: &'a str,
    /// The sender's display name ("Jane Doe (via Google Docs)").
    pub name: &'a str,
    pub subject: &'a str,
    pub labels: &'a [String],
    pub to: Vec<String>,
    pub cc: Vec<String>,
    /// It carried List-Unsubscribe, List-Id or Precedence: bulk/list.
    pub list: bool,
}

/// To and Cc addresses of an indexed message, and whether it came from a list.
pub fn recipients(
    db: &Connection,
    account: &str,
    id: &str,
) -> Result<(Vec<String>, Vec<String>, bool)> {
    let rowid: Option<i64> = db
        .prepare_cached("SELECT rowid FROM messages WHERE account = ?1 AND id = ?2")?
        .query_row([account, id], |r| r.get(0))
        .optional()?;
    let (mut to, mut cc) = (Vec::new(), Vec::new());
    if let Some(rowid) = rowid {
        let mut st = db.prepare_cached(
            "SELECT role, email FROM addrs WHERE msg = ?1 AND role IN ('to', 'cc')",
        )?;
        for r in st.query_map([rowid], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })? {
            let (role, email) = r?;
            if role == "to" {
                to.push(email)
            } else {
                cc.push(email)
            }
        }
    }
    let list = db
        .prepare_cached("SELECT is_list FROM lists WHERE account = ?1 AND id = ?2")?
        .query_row([account, id], |r| r.get::<_, bool>(0))
        .optional()?
        .unwrap_or(false);
    Ok((to, cc, list))
}

/// The headers that make mail list mail, kept in the index (`lists`) and shown on each hit.
pub const LIST_HEADERS: &[&str] = &[
    "List-Unsubscribe",
    "List-Unsubscribe-Post",
    "List-Id",
    "Precedence",
];

/// Whether Gmail headers mark a message as list or bulk mail.
pub fn list_headers(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("List-Unsubscribe")
            || k.eq_ignore_ascii_case("List-Id")
            || (k.eq_ignore_ascii_case("Precedence")
                && matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "bulk" | "list" | "junk"
                ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn who() -> Who {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect();
        Who {
            own: s(&["me@corp.example"]),
            domains: [("work".to_string(), "corp.example".to_string())].into(),
            contacts: s(&["client@partner.example"]),
            robots: HashSet::new(),
            bulk: s(&["boss@corp.example", "digest@news.example"]),
            unread: HashSet::new(),
        }
    }

    fn rank(
        email: &str,
        to: &[&str],
        cc: &[&str],
        labels: &[&str],
        list: bool,
    ) -> (u8, &'static str, &'static str) {
        let labels: Vec<String> = labels.iter().map(|x| x.to_string()).collect();
        let r = who().rank(&Msg {
            account: "work",
            email,
            name: "",
            subject: "Quarterly plan",
            labels: &labels,
            to: to.iter().map(|x| x.to_string()).collect(),
            cc: cc.iter().map(|x| x.to_string()).collect(),
            list,
        });
        (r.tier, r.kind, r.addressed)
    }

    #[test]
    fn colleagues_to_the_owner_first_then_cc_then_known_people_then_machines() {
        assert_eq!(
            rank("ann@corp.example", &["me@corp.example"], &[], &[], false),
            (1, "colleague", "to")
        );
        // writes a lot and is rarely answered: still a colleague, not bulk
        assert_eq!(
            rank(
                "boss@corp.example",
                &["team@corp.example"],
                &["me@corp.example"],
                &[],
                false
            ),
            (2, "colleague", "cc")
        );
        assert_eq!(
            rank("ann@corp.example", &["all@corp.example"], &[], &[], false),
            (2, "colleague", "list")
        );
        assert_eq!(
            rank(
                "client@partner.example",
                &["me@corp.example"],
                &[],
                &[],
                false
            ),
            (3, "known", "to")
        );
        assert_eq!(
            rank(
                "client@partner.example",
                &[],
                &["me@corp.example"],
                &[],
                false
            ),
            (4, "known", "cc")
        );
        assert_eq!(
            rank("new@other.example", &["me@corp.example"], &[], &[], false),
            (4, "stranger", "to")
        );
        // machines, whatever the domain
        assert_eq!(
            rank(
                "noreply@corp.example",
                &["me@corp.example"],
                &[],
                &[],
                false
            )
            .0,
            5
        );
        assert_eq!(
            rank("hr@corp.example", &["me@corp.example"], &[], &[], true).0,
            5
        );
        assert_eq!(
            rank("digest@news.example", &["me@corp.example"], &[], &[], false),
            (5, "bulk", "to")
        );
        assert_eq!(
            rank(
                "new@other.example",
                &["me@corp.example"],
                &[],
                &["CATEGORY_UPDATES"],
                false
            ),
            (5, "bulk", "to")
        );
        assert_eq!(
            rank(
                "ann@corp.example",
                &["me@corp.example"],
                &[],
                &["CATEGORY_UPDATES"],
                false
            )
            .0,
            1
        );
        assert_eq!(
            rank(
                "alerts@sns.amazonaws.com",
                &["me@corp.example"],
                &[],
                &[],
                false
            )
            .0,
            5
        );
    }

    #[test]
    fn a_free_mail_account_has_no_colleagues() {
        let mut w = who();
        w.domains.clear();
        assert_eq!(w.kind("work", "ann@corp.example"), "stranger");
    }

    #[test]
    fn list_headers_mark_bulk_mail() {
        let h = |k: &str, v: &str| vec![(k.to_string(), v.to_string())];
        assert!(list_headers(&h("List-Unsubscribe", "<https://x>")));
        assert!(list_headers(&h("list-id", "team.lists.example")));
        assert!(list_headers(&h("Precedence", "bulk")));
        assert!(!list_headers(&h("Precedence", "first-class")));
    }

    fn via(email: &str, name: &str) -> (u8, &'static str, Option<String>) {
        let me = "me@corp.example".to_string();
        let r = who().rank(&Msg {
            account: "work",
            email,
            name,
            subject: "Re: PR #12",
            labels: &[],
            to: vec![me],
            cc: vec![],
            list: false,
        });
        (r.tier, r.kind, r.via.map(|(s, p)| format!("{s}: {p}")))
    }

    #[test]
    fn a_person_behind_a_notifier_stays_machine_mail_with_a_via_marker() {
        assert_eq!(
            via("pullrequests-reply@bitbucket.org", "Jane Reviewer"),
            (5, "bulk", Some("Bitbucket: Jane Reviewer".into()))
        );
        assert_eq!(
            via(
                "drive-shares-dm-noreply@google.com",
                "Sam Other (via Google Docs)"
            ),
            (5, "bulk", Some("Google Docs: Sam Other".into()))
        );
        assert_eq!(
            via("jira@corp-team.atlassian.net", "Sam Other (Jira)").2,
            Some("Jira: Sam Other".into())
        );
        assert_eq!(via("jira@corp-team.atlassian.net", "Sam Other (Jira)").0, 5);
        for (email, name) in [
            ("notifications@github.com", "github-actions[bot]"),
            ("notifications@github.com", "dependabot[bot]"),
            ("noreply@github.com", "GitHub"),
            ("support+notifications@figma.com", "Figma"),
            (
                "pullrequests-reply@bitbucket.org",
                "Code Reviewer via Bitbucket",
            ),
        ] {
            assert_eq!(via(email, name), (5, "bulk", None), "{name}");
        }
    }
}
