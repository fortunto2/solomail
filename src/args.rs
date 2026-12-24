//! A small argument parser: positional words, `--name value` options, switches.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result, bail};

const VALUED: &[(&str, &[&str])] = &[
    ("limit", &["-n", "--limit"]),
    ("account", &["-a", "--account"]),
    ("workers", &["--workers"]),
    ("rate", &["--rate"]),
    ("days", &["--days"]),
    ("plan", &["--plan"]),
    ("contacts", &["--contacts"]),
    ("selectors", &["--selectors"]),
    ("headers", &["--headers"]),
    ("index", &["--index"]),
    ("name", &["--name"]),
    ("out", &["--out"]),
    ("backfill", &["--backfill"]),
];
const SEND: &[(&str, &[&str])] = &[
    ("account", &["-a", "--account"]),
    ("from", &["--from"]),
    ("name", &["--name"]),
    ("to", &["--to"]),
    ("cc", &["--cc"]),
    ("subject", &["--subject"]),
    ("body-file", &["--body-file"]),
    ("reply-to-thread", &["--reply-to-thread"]),
    ("draft", &["--draft"]),
];
const SEND_SWITCHES: &[(&str, &[&str])] = &[
    ("yes", &["--yes"]),
    ("json", &["--json"]),
    ("again", &["--again"]),
    ("handover", &["--handover"]),
];
const SWITCHES: &[(&str, &[&str])] = &[
    ("json", &["--json"]),
    ("from-gws", &["--from-gws"]),
    ("write", &["--write"]),
    ("yes", &["-y", "--yes"]),
    ("judge", &["--judge"]),
    ("all", &["--all"]),
    ("full", &["--full"]),
];

pub struct Args {
    pub pos: Vec<String>,
    vals: HashMap<&'static str, String>,
    switches: HashSet<&'static str>,
}

impl Args {
    pub fn parse(raw: &[String]) -> Result<Self> {
        Self::parse_options(raw, false)
    }

    /// Require the full --yes for delivery and reject ambiguous repeated fields.
    pub fn parse_send(raw: &[String]) -> Result<Self> {
        let a = Self::parse_options(raw, true)?;
        if !a.pos.is_empty() {
            bail!("send takes options only");
        }
        Ok(a)
    }

    fn parse_options(raw: &[String], send: bool) -> Result<Self> {
        let (valued, switches) = if send {
            (SEND, SEND_SWITCHES)
        } else {
            (VALUED, SWITCHES)
        };
        let mut a = Self {
            pos: Vec::new(),
            vals: HashMap::new(),
            switches: HashSet::new(),
        };
        let mut it = raw.iter();
        while let Some(arg) = it.next() {
            // Everything after `--` is the query, so it may start with a dash.
            if arg == "--" {
                a.pos.extend(it.by_ref().cloned());
                break;
            }
            if let Some((name, _)) = valued.iter().find(|(_, s)| s.contains(&arg.as_str())) {
                let v = it.next().with_context(|| format!("{arg} needs a value"))?;
                if send && v.starts_with("--") {
                    bail!("{arg} needs a value, got {v}");
                }
                if a.vals.insert(name, v.clone()).is_some() && send {
                    bail!("repeated option: --{name}");
                }
            } else if let Some((name, _)) = switches.iter().find(|(_, s)| s.contains(&arg.as_str()))
            {
                a.switches.insert(name);
            } else if arg.starts_with('-') && arg.len() > 1 {
                bail!("unknown option: {arg}");
            } else {
                a.pos.push(arg.clone());
            }
        }
        Ok(a)
    }

    /// Refuse an option `command` does not take, and a word past the `words` it reads. Left unread,
    /// `archive QUERY --plan ID` would look limited to that plan and take everything the query
    /// finds, and `keep account:work` would take every account.
    pub fn only(&self, command: &str, takes: &[&str], words: usize) -> Result<()> {
        if let Some(word) = self.pos.get(words) {
            bail!("{command} does not read `{word}`; nothing was done");
        }
        let mut given = self.vals.keys().chain(&self.switches);
        if let Some(name) = given.find(|name| !takes.contains(name)) {
            bail!("{command} takes no --{name}; nothing was done");
        }
        Ok(())
    }

    pub fn val(&self, name: &str) -> Option<&str> {
        self.vals.get(name).map(String::as_str)
    }

    pub fn on(&self, name: &str) -> bool {
        self.switches.contains(name)
    }

    pub fn num(&self, name: &str, default: usize) -> Result<usize> {
        self.val(name).map_or(Ok(default), |v| {
            v.parse()
                .with_context(|| format!("--{name} must be a number, got {v}"))
        })
    }

    /// Every positional word from `i` on, as one query.
    pub fn words(&self, i: usize, what: &str) -> Result<String> {
        self.arg(i, what)?;
        Ok(self.pos[i..].join(" "))
    }

    pub fn arg(&self, i: usize, what: &str) -> Result<&str> {
        self.pos
            .get(i)
            .map(String::as_str)
            .with_context(|| format!("missing {what}"))
    }
}
