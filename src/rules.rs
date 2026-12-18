//! The owner's weights for the inbox, in `rules.toml` next to the accounts file (asked
//! 2026-12-18: the agent that triages the mail tunes them as it goes, without a rebuild).
//! Read on every call, so a change counts from the next search or inbox view.
//!
//! ```toml
//! [weights]            # any term of the score; the rest keep their defaults
//! contact = 3
//! important = 2        # the score from which a message counts as important
//!
//! [[rule]]
//! from = "*.gov.tr"    # address, domain, glob (* ?) or re:<regex>; case ignored
//! subject = "re:fatura|invoice"
//! score = 4
//! why = "tax office"
//!
//! [[rule]]
//! from = "zorro-apps.com"
//! waits = false        # never waits for a reply (true: always does, unless answered)
//! tier = 5             # where it sorts: 1 colleague .. 5 machine mail
//! ```
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::{Deserialize, Serialize};

/// Every term of an inbox score. Defaults are the values the code used before the file.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Weights {
    /// the owner writes to them
    pub contact: i32,
    /// `[inbox] ignore`
    pub ignored: i32,
    /// a thread the owner answered
    pub answered: i32,
    /// waits for the owner's reply
    pub waiting: i32,
    /// Gmail's IMPORTANT label
    pub gmail_important: i32,
    /// a label under `[inbox] important`
    pub important_label: i32,
    /// a label under `[inbox] noise`
    pub noise_label: i32,
    pub starred: i32,
    /// promotions, social or forums
    pub promotions: i32,
    pub updates: i32,
    /// a robot or role address
    pub robot: i32,
    /// the decision model's action, at full weight when its p >= 0.6, half below
    pub model_reply: i32,
    pub model_read: i32,
    pub model_drop: i32,
    /// the decision model's importance: >= 2.5, >= 2.0, < 1.5
    pub importance_high: i32,
    pub importance_mid: i32,
    pub importance_low: i32,
    /// the score from which a message counts as important
    pub important: i32,
}

impl Default for Weights {
    fn default() -> Self {
        Self {
            contact: 3,
            ignored: -10,
            answered: 2,
            waiting: 2,
            gmail_important: 1,
            important_label: 3,
            noise_label: -3,
            starred: 2,
            promotions: -3,
            updates: -1,
            robot: -2,
            model_reply: 3,
            model_read: 1,
            model_drop: -3,
            importance_high: 2,
            importance_mid: 1,
            importance_low: -1,
            important: 2,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account: Option<String>,
    #[serde(default)]
    score: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    waits: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tier: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    why: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawRules {
    weights: Weights,
    rule: Vec<RawRule>,
}

/// A sender or subject pattern: `re:<regex>`, a glob with `*`/`?`, else an address or a
/// domain (for `from`) or a phrase (for `subject`). Case is ignored.
#[derive(Debug, Clone)]
enum Pat {
    Re(Regex),
    Plain(String),
}

impl Pat {
    fn new(p: &str) -> Result<Self> {
        let p = p.trim();
        if let Some(re) = p.strip_prefix("re:") {
            return Ok(Pat::Re(
                Regex::new(&format!("(?i){re}")).with_context(|| format!("regex {re:?}"))?,
            ));
        }
        if p.contains(['*', '?']) {
            let re: String = p
                .chars()
                .map(|c| match c {
                    '*' => ".*".to_string(),
                    '?' => ".".to_string(),
                    c => regex::escape(&c.to_string()),
                })
                .collect();
            // a glob over a domain ("*.gov.tr") also matches the address under it
            return Ok(Pat::Re(Regex::new(&format!("(?i)^(.*@)?{re}$"))?));
        }
        Ok(Pat::Plain(p.to_lowercase()))
    }

    fn sender(&self, email: &str) -> bool {
        let email = email.to_lowercase();
        match self {
            Pat::Re(r) => r.is_match(&email),
            Pat::Plain(p) => {
                email == *p
                    || email.ends_with(&format!("@{p}"))
                    || email.ends_with(&format!(".{p}"))
            }
        }
    }

    fn text(&self, s: &str) -> bool {
        match self {
            Pat::Re(r) => r.is_match(s),
            Pat::Plain(p) => s.to_lowercase().contains(p.as_str()),
        }
    }
}

/// One `[[rule]]`: every field given must match.
#[derive(Debug, Clone)]
pub struct Rule {
    from: Option<Pat>,
    subject: Option<Pat>,
    account: Option<String>,
    pub score: i32,
    pub waits: Option<bool>,
    pub tier: Option<u8>,
    pub why: String,
}

impl Rule {
    pub fn matches(&self, account: &str, email: &str, subject: &str) -> bool {
        self.account.as_deref().is_none_or(|a| a == account)
            && self.from.as_ref().is_none_or(|p| p.sender(email))
            && self.subject.as_ref().is_none_or(|p| p.text(subject))
    }
}

#[derive(Debug, Clone, Default)]
pub struct Rules {
    pub weights: Weights,
    pub rules: Vec<Rule>,
}

impl Rules {
    /// The rules that match a message, in file order.
    pub fn matching<'a>(
        &'a self,
        account: &'a str,
        email: &'a str,
        subject: &'a str,
    ) -> impl Iterator<Item = &'a Rule> + 'a {
        self.rules
            .iter()
            .filter(move |r| r.matches(account, email, subject))
    }
}

/// Whether a message waits for a reply once the owner's rules have their say: the last
/// matching rule with `waits` decides, still not when the owner answered since.
pub fn waits(mine: &[&Rule], base: bool, replied: Option<i64>, date_ms: i64) -> bool {
    match mine.iter().rev().find_map(|r| r.waits) {
        Some(w) => w && replied.is_none_or(|t| t < date_ms),
        None => base,
    }
}

pub fn path() -> PathBuf {
    crate::config_path().with_file_name("rules.toml")
}

/// The rules file, or the defaults when there is none. A file that does not parse is an
/// error naming it: a typo must not silently reset every weight.
pub fn load() -> Result<Rules> {
    match std::fs::read_to_string(path()) {
        Ok(raw) => parse(&raw).with_context(|| format!("{}", path().display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Rules::default()),
        Err(e) => Err(e).with_context(|| format!("{}", path().display())),
    }
}

pub fn parse(raw: &str) -> Result<Rules> {
    let raw: RawRules = toml::from_str(raw)?;
    let mut rules = Vec::new();
    for (i, r) in raw.rule.into_iter().enumerate() {
        if r.from.is_none() && r.subject.is_none() && r.account.is_none() {
            bail!(
                "rule {} matches everything: give from, subject or account",
                i + 1
            );
        }
        if r.tier.is_some_and(|t| !(1..=5).contains(&t)) {
            bail!("rule {}: tier is 1 to 5", i + 1);
        }
        let why = r.why.clone().unwrap_or_else(|| {
            let what = [r.from.as_deref(), r.subject.as_deref()]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" ");
            format!("your rule {what}")
        });
        rules.push(Rule {
            from: r.from.as_deref().map(Pat::new).transpose()?,
            subject: r.subject.as_deref().map(Pat::new).transpose()?,
            account: r.account,
            score: r.score,
            waits: r.waits,
            tier: r.tier,
            why,
        });
    }
    Ok(Rules {
        weights: raw.weights,
        rules,
    })
}

/// The weights in force, as TOML: what `solomail rules` prints.
pub fn effective() -> Result<String> {
    let r = load()?;
    Ok(format!(
        "# {} ({} rules)\n[weights]\n{}",
        path().display(),
        r.rules.len(),
        toml::to_string(&r.weights)?
    ))
}
