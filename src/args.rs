//! A small argument parser: positional words, `--name value` options, switches.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result, bail};

const VALUED: &[(&str, &[&str])] = &[
    ("limit", &["-n", "--limit"]),
    ("account", &["-a", "--account"]),
    ("workers", &["--workers"]),
    ("rate", &["--rate"]),
    ("days", &["--days"]),
    ("contacts", &["--contacts"]),
    ("selectors", &["--selectors"]),
    ("headers", &["--headers"]),
];
const SWITCHES: &[(&str, &[&str])] = &[
    ("json", &["--json"]),
    ("from-gws", &["--from-gws"]),
    ("write", &["--write"]),
    ("yes", &["-y", "--yes"]),
    ("judge", &["--judge"]),
    ("all", &["--all"]),
];

pub struct Args {
    pub pos: Vec<String>,
    vals: HashMap<&'static str, String>,
    switches: HashSet<&'static str>,
}

impl Args {
    pub fn parse(raw: &[String]) -> Result<Self> {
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
            if let Some((name, _)) = VALUED.iter().find(|(_, s)| s.contains(&arg.as_str())) {
                let v = it.next().with_context(|| format!("{arg} needs a value"))?;
                a.vals.insert(name, v.clone());
            } else if let Some((name, _)) = SWITCHES.iter().find(|(_, s)| s.contains(&arg.as_str()))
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
