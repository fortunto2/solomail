//! solomail: a local mail index, searched offline and kept current by
//! `solomail sync`. The CLI can also manage mail and draft or send through Gmail.

pub mod act;
pub mod approve;
pub mod args;
pub mod attach;
pub mod auth;
pub mod cli;
pub mod google;
pub mod graph;
pub mod guard;
pub mod imap;
pub mod inbox;
pub mod judge;
pub mod keystore;
pub mod mailroom;
pub mod mcp;
pub mod parse;
mod paths;
pub mod rank;
pub mod rules;
pub mod search;
pub mod secrets;
pub mod send;
pub mod store;
pub mod sync;
#[cfg(test)]
mod tests;
mod text;
pub mod tidy;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde_json::Value;

use crate::paths::{env_path, expand, home};

/// One mailbox: a short name, the gws config dir whose OAuth client it uses,
/// and the address it must sign in as, when known.
#[derive(Debug, Clone)]
pub struct Account {
    pub name: String,
    pub gws_dir: PathBuf,
    pub email: Option<String>,
    /// A Gmail search limiting what the full import lists (e.g. `newer_than:3y`);
    /// new mail arrives through history whatever it says.
    pub query: Option<String>,
    /// Message gets per second at most (`rate = 2.5`): leaves room in a small
    /// per-user quota for gws, which shares the OAuth client's project.
    pub rate: Option<f64>,
    /// An IMAP server instead of Gmail (`imap = "imap.mail.me.com"`): signs in as
    /// `email` with an app password from the keystore; `gws_dir` is empty.
    pub imap: Option<String>,
    /// A Mailroom instance instead (`mailroom = "https://mail.example.com"`): its received
    /// mail, read-only, with an API key from the keystore; `gws_dir` is empty.
    pub mailroom: Option<String>,
}

pub fn db_path() -> PathBuf {
    env_path("SOLOMAIL_DB").unwrap_or_else(|| home().join(".solo").join("mail").join("mail.db"))
}

pub(crate) fn config_path() -> PathBuf {
    env_path("SOLOMAIL_ACCOUNTS")
        .unwrap_or_else(|| home().join(".solo").join("mail").join("accounts.toml"))
}

/// The accounts in `~/.solo/mail/accounts.toml`:
///
/// ```toml
/// [accounts.work]
/// gws = "~/.config/gws-work"     # its client_secret.json is the OAuth client
/// email = "me@example.com"       # optional: the login must be this address
/// query = "newer_than:3y"        # optional: what the full import lists
/// rate = 2.5                     # optional: message gets per second at most
///
/// [accounts.icloud]               # an IMAP box instead (iCloud, Fastmail...)
/// imap = "imap.mail.me.com"       # the server, TLS on port 993
/// email = "me@icloud.com"         # the address it signs in as
///
/// [accounts.mailroom]             # a Mailroom instance's received mail, read-only
/// mailroom = "https://mail.example.com"
/// ```
///
/// Without the file: every `~/.config/gws-<name>/` holding a client_secret.json.
pub fn accounts() -> Result<Vec<Account>> {
    let path = config_path();
    if path.exists() {
        return parse_accounts(&std::fs::read_to_string(&path)?)
            .with_context(|| format!("reading {}", path.display()));
    }
    let mut out = Vec::new();
    for e in std::fs::read_dir(home().join(".config"))
        .into_iter()
        .flatten()
        .flatten()
    {
        let name = e.file_name().to_string_lossy().into_owned();
        if let Some(short) = name.strip_prefix("gws-")
            && e.path().join("client_secret.json").exists()
        {
            out.push(Account {
                name: short.to_string(),
                gws_dir: e.path(),
                email: None,
                query: None,
                rate: None,
                imap: None,
                mailroom: None,
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

pub fn parse_accounts(raw: &str) -> Result<Vec<Account>> {
    let v: toml::Value = toml::from_str(raw)?;
    let Some(table) = v.get("accounts").and_then(toml::Value::as_table) else {
        bail!("no [accounts.<name>] tables");
    };
    let mut out = Vec::new();
    for (name, a) in table {
        let imap = a
            .get("imap")
            .and_then(toml::Value::as_str)
            .map(String::from);
        let mailroom = a
            .get("mailroom")
            .and_then(toml::Value::as_str)
            .map(String::from);
        let gws = a.get("gws").and_then(toml::Value::as_str);
        let gws_dir = match (gws, &imap, &mailroom) {
            (Some(g), None, None) => expand(g),
            (None, Some(_), None) | (None, None, Some(_)) => PathBuf::new(),
            (None, None, None) => {
                bail!("account {name} has none of a `gws` dir, an `imap` server, a `mailroom` URL")
            }
            _ => bail!("account {name} has more than one of `gws`, `imap`, `mailroom`: pick one"),
        };
        if imap.is_some() && a.get("email").is_none() {
            bail!("IMAP account {name} needs `email`, the address it signs in as");
        }
        out.push(Account {
            name: name.clone(),
            gws_dir,
            email: a
                .get("email")
                .and_then(toml::Value::as_str)
                .map(str::to_lowercase),
            query: a
                .get("query")
                .and_then(toml::Value::as_str)
                .map(String::from),
            rate: a
                .get("rate")
                .and_then(|r| r.as_float().or(r.as_integer().map(|i| i as f64))),
            imap,
            mailroom,
        });
    }
    Ok(out)
}

/// `[inbox]` in the accounts file: user labels (by name; a prefix matches its
/// children, `Gov` matches `Gov/Tax`) that make a message matter or not.
#[derive(Debug, Clone, Default)]
pub struct InboxConfig {
    pub important: Vec<String>,
    pub noise: Vec<String>,
    /// Addresses or domains (`[inbox] ignore`) whose mail never counts as important or as
    /// waiting for a reply, even in a thread the owner answered: cold sequences, pitches.
    pub ignore: Vec<String>,
}

impl InboxConfig {
    /// Whether `email` is on the ignore list, as an address or under a listed domain.
    pub fn ignored(&self, email: &str) -> bool {
        let email = email.to_ascii_lowercase();
        self.ignore.iter().any(|i| {
            let i = i.to_ascii_lowercase();
            email == i || email.ends_with(&format!("@{i}")) || email.ends_with(&format!(".{i}"))
        })
    }
}

pub fn inbox_config() -> InboxConfig {
    let Ok(raw) = std::fs::read_to_string(config_path()) else {
        return InboxConfig::default();
    };
    let Ok(v) = toml::from_str::<toml::Value>(&raw) else {
        return InboxConfig::default();
    };
    let list = |k: &str| -> Vec<String> {
        v.get("inbox")
            .and_then(|i| i.get(k))
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str().map(String::from))
            .collect()
    };
    InboxConfig {
        important: list("important"),
        noise: list("noise"),
        ignore: list("ignore"),
    }
}

/// The named account, or every account when `name` is None.
pub fn pick(name: Option<&str>) -> Result<Vec<Account>> {
    let all = accounts()?;
    if all.is_empty() {
        bail!(
            "no mail accounts: write {} (see `solomail --help`)",
            config_path().display()
        );
    }
    match name {
        None => Ok(all),
        Some(n) => {
            let names: Vec<&str> = all.iter().map(|a| a.name.as_str()).collect();
            let found = all.iter().find(|a| a.name == n).cloned();
            found
                .map(|a| vec![a])
                .with_context(|| format!("no account {n}; configured: {}", names.join(", ")))
        }
    }
}

/// Search the index. `query` may carry Gmail operators (see search.rs).
pub fn search_at(path: &Path, query: &str, account: Option<&str>, n: usize) -> Result<Vec<Value>> {
    let st = store::Store::open(path)?;
    let q = search::Query::parse(query, account, chrono::Utc::now().timestamp_millis())?;
    q.run(&st.db, n)
}

/// The messages a bulk action (archive, trash) takes: the same operators, read strictly
/// (`Query::parse_strict`), at most `n`. The flag says that the limit left some out.
pub fn select_at(
    path: &Path,
    query: &str,
    account: Option<&str>,
    n: usize,
) -> Result<(Vec<Value>, bool)> {
    let st = store::Store::open(path)?;
    let q = search::Query::parse_strict(query, account, chrono::Utc::now().timestamp_millis())?;
    let mut hits = q.run(&st.db, n.saturating_add(1))?;
    let more = hits.len() > n;
    hits.truncate(n);
    Ok((hits, more))
}
