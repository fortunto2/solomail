//! Secrets never enter the index: subject, snippet and body pass through
//! `redact` first. Mail carries them (password resets, API keys pasted into a
//! thread, deploy notices), and an index is one more copy of them.
//!
//! Taken from solograph (github.com/fortunto2/solograph), whose rules are
//! solo-factory's secret_guard hook, adapted from ScreenShield's leak detectors.
//! A token is replaced whole; an assignment keeps its name, so `OPENAI_API_KEY=`
//! is still found and only the value is gone.
//!
//! Since 2026-12-18 also what mail carries most: login and confirmation codes, links that log
//! in or reset a password (the whole link when its path says so, else the value of a
//! token-bearing parameter: token, code, key, sig, otp, ...), two-part JWTs, an AWS secret next
//! to its key id, card numbers (Luhn), "password:" in several languages. Applied at
//! index time and again when mail is read (thread, search hit, PDF text, the Jev check), so
//! nothing an agent or a model server sees carries them, and old index rows get the new rules.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;

const TOKEN_RULES: &[(&str, &str)] = &[
    (
        "private-key-block",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)",
    ),
    ("anthropic-key", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    ("openai-key", r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}"),
    ("aws-access-key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    (
        "github-token",
        r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})",
    ),
    ("stripe-live-key", r"\b[sr]k_live_[0-9a-zA-Z]{20,}"),
    ("slack-token", r"\bxox[baprs]-[0-9A-Za-z-]{10,}"),
    ("google-api-key", r"\bAIza[0-9A-Za-z_-]{35}"),
    ("huggingface-token", r"\bhf_[A-Za-z0-9]{34,}"),
    ("telegram-bot-token", r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b"),
    // a link that logs in, resets a password or confirms an account is a key in itself
    (
        "login-link",
        r#"(?i)https?://[^\s<>"')\]]*(?:reset|magic|login|log-in|signin|sign-in|sign_in|verify|verification|confirm|activate|unlock|auth|otp|token|invite|onetime|one-time)[^\s<>"')\]]*"#,
    ),
    (
        "card-number",
        r"\b(?:\d{4}[ -]){3}\d{1,7}\b|\b[3-6]\d{14,15}\b",
    ),
    (
        "jwt",
        // a signed token, or its header and payload alone (eyJ... is base64 of '{"')
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]{8,})?",
    ),
];

/// The words for a login code. A pattern goes on from them.
macro_rules! code_word {
    () => {
        r"(?i)(?:\b(?:code|codes|kod|kodu|pin|otp|passcode|verification|doğrulama|dogrulama|bestätigungscode|código)\b|код\w*|подтвержд\w*)"
    };
}

/// What a login code is for, in the words that stand before it.
macro_rules! code_purpose {
    () => {
        r"(?:verification|confirmation|authentication|activation|security|access|login|log-in|signin|sign-in|one-time|doğrulama|dogrulama|giriş|onay|güvenlik)"
    };
}

/// Assignments: (rule, pattern with the value as group `v`).
const VALUE_RULES: &[(&str, &str)] = &[
    (
        "env-secret",
        r#"\b[A-Z][A-Z0-9_]*(?:SECRET|TOKEN|API_KEY|APIKEY|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*\s*[:=]\s*["']?(?P<v>[^\s"'`,;)\[]{12,})"#,
    ),
    (
        "dsn-password",
        r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@]+:(?P<v>[^\s@/]{4,})@",
    ),
    (
        "password",
        r#"(?i)(?:\b(?:password|passwd|pwd|passwort|parola|şifre|sifre|contraseña|senha)|пароль)\s*[:=]\s*["']?(?P<v>[^\s"'`,;)\[]{4,})"#,
    ),
    // a URL parameter that carries a credential: the value goes, the link stays readable
    (
        "url-token",
        r#"(?i)[?&#;](?:token|access_token|id_token|refresh_token|auth|auth_token|authtoken|code|key|api_key|apikey|sig|signature|otp|magic|magic_token|reset|reset_token|login_token|confirmation_token|session|session_id|sid|secret|ticket|hash)=(?P<v>[^&#\s<>"')\]]{8,})"#,
    ),
    // the 40-character AWS secret after its label or right after an access key id
    (
        "aws-secret-key",
        r"(?i)(?:aws_?secret_?access_?key|secret\s*access\s*key|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b)[\s\S]{0,60}?[^A-Za-z0-9/+](?P<v>[A-Za-z0-9/+]{40})(?:[^A-Za-z0-9/+=]|$)",
    ),
    (
        "login-code",
        concat!(code_word!(), r"[^\d\n]{0,40}?\b(?P<v>\d{4,8})\b"),
    ),
    // a code at the head of the next line: closed off there (its line or its sentence ends),
    // or announced by a colon. `ships code`, then `10000 people came`, is neither.
    (
        "login-code",
        concat!(
            code_word!(),
            r"[^\d\n]{0,40}\n[\s*_>]*(?P<v>\d{4,8})[*_]*(?:[.,;!)]?\s*(?m:$)|[.,;!)]\s|\s+[(–—-])"
        ),
    ),
    (
        "login-code",
        concat!(
            code_word!(),
            r"[^\d\n]{0,40}:[\s*_]*\n[\s*_>]*(?P<v>\d{4,8})[*_]*\s"
        ),
    ),
    // `Your verification code`, then `Use 482915 to sign in`: what names its purpose is a login
    // code, whatever line its number is on
    (
        "login-code",
        concat!(
            r"(?i)(?:\b",
            code_purpose!(),
            r"\s+(?:\S+\s+)?(?:codes?|kod\w*)\b|\b(?:otp|passcode)\b|код\w*\s+(?:для\s+)?(?:подтвержд|доступ|вход)\w*)\D{0,40}?\b(?P<v>\d{4,8})\b"
        ),
    ),
];

static PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)x{3,}|\*{3,}|your|example|changeme|placeholder|dummy|redacted|<|>|\$|\{|\.\.\.",
    )
    .expect("static regex")
});
/// A login link counts only with a token in it: a run of 20+ URL-safe characters.
static LONG_RUN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9_%-]{20,}").expect("static regex"));
/// Words that follow "password:" in prose, not passwords.
static COMMON_WORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(must|should|will|was|has|reset|changed|required|expired|incorrect|needs|is|the|your|new|old|updated|forgotten)$")
        .expect("static regex")
});

/// A subject that brings the reader a login code, by its purpose or by its own word. `Domain
/// verification` brings none.
static CODE_SUBJECT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)\b",
        code_purpose!(),
        r"\s+(?:\S+\s+)?(?:codes?|kod\w*|pin)\b|\b(?:otp|passcode|bestätigungscode)\b",
        r"|код\w*\s+(?:для\s+)?(?:подтвержд|доступ|вход)\w*"
    ))
    .expect("static regex")
});
/// `Your code`, `Your Acme code`: a login code too, unless a word says it is another one. `Your
/// code review` goes on after it and is none.
static YOUR_CODE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)\b(?:your|tu|seu|dein|ihr)\s+(?:\S+\s+){0,2}(?:code|código|pin)(?:\W*$|\s+(?:for|from|to)\b)",
        r"|ваш\w*\s+(?:\S+\s+)?код(?:\s+\S+)?\W*$"
    ))
    .expect("static regex")
});
static OTHER_CODE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:discount|promo\w*|coupon|voucher|referral|gift|reward|invit\w*|qr|bar|source|zip|postal|area|country|tax|order|booking|tracking|sample|first)\b|скидк|промо|купон|заказ|товар",
    )
    .expect("static regex")
});
/// The number such a letter opens with.
static FIRST_NUMBER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\D{0,40}?\b(\d{4,8})\b").expect("static regex"));

/// A year next to the word "code" is not a code.
fn is_year(v: &str) -> bool {
    v.len() == 4 && (v.starts_with("19") || v.starts_with("20"))
}

/// A token, not a slug: several digits, and not words joined by hyphens.
fn token_like(run: &str) -> bool {
    let digits = run.chars().filter(char::is_ascii_digit).count();
    let words = run
        .split('-')
        .filter(|w| w.len() >= 3 && w.chars().all(|c| c.is_ascii_lowercase()))
        .count();
    digits >= 4 && words < 3
}

/// Card numbers pass the Luhn check; most other long digit runs do not.
fn luhn(v: &str) -> bool {
    let d: Vec<u32> = v.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&d.len()) {
        return false;
    }
    let sum: u32 = d
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &x)| {
            if i % 2 == 1 {
                let y = x * 2;
                if y > 9 { y - 9 } else { y }
            } else {
                x
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

static DIGIT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d").expect("static regex"));

struct Rule {
    name: &'static str,
    re: Regex,
}

fn compile(src: &[(&'static str, &str)]) -> Vec<Rule> {
    src.iter()
        .map(|(name, p)| Rule {
            name,
            re: Regex::new(p).expect("static secret rule"),
        })
        .collect()
}

static TOKENS: LazyLock<Vec<Rule>> = LazyLock::new(|| compile(TOKEN_RULES));
static VALUES: LazyLock<Vec<Rule>> = LazyLock::new(|| compile(VALUE_RULES));

/// A value counts when it is not a placeholder and mixes character classes.
fn looks_secret(v: &str) -> bool {
    // A URL is an endpoint (OAUTH_TOKEN_URL), not a secret; credentials inside
    // one are dsn-password's.
    if PLACEHOLDER.is_match(v) || v.contains("EXAMPLE") || v.contains("://") {
        return false;
    }
    let classes = [
        v.chars().any(|c| c.is_ascii_lowercase()),
        v.chars().any(|c| c.is_ascii_uppercase()),
        v.chars().any(|c| c.is_ascii_digit()),
    ];
    classes.iter().filter(|x| **x).count() >= 2
}

/// Every (rule, secret) in `text`, as secret_guard's find() reports them.
fn find(text: &str) -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = Vec::new();
    for r in TOKENS.iter() {
        for m in r.re.find_iter(text) {
            let v = m.as_str();
            if r.name == "aws-access-key" && v.contains("EXAMPLE") {
                continue;
            }
            if matches!(r.name, "openai-key" | "jwt") && !DIGIT.is_match(v) {
                continue;
            }
            if r.name == "login-link" && !LONG_RUN.find_iter(v).any(|m| token_like(m.as_str())) {
                continue;
            }
            if r.name == "card-number" && !luhn(v) {
                continue;
            }
            out.push((r.name, v.to_string()));
        }
    }
    for r in VALUES.iter() {
        for c in r.re.captures_iter(text) {
            let v = c.name("v").map_or("", |m| m.as_str());
            let keep = if r.name == "dsn-password" {
                !PLACEHOLDER.is_match(v)
            } else if r.name == "login-code" {
                !is_year(v)
            } else if r.name == "url-token" {
                // a token mixes letters and digits or is long; a word (?code=promo) is not one
                !PLACEHOLDER.is_match(v) && (looks_secret(v) || v.len() >= 20)
            } else if r.name == "password" {
                !PLACEHOLDER.is_match(v) && !COMMON_WORD.is_match(v)
            } else {
                looks_secret(v)
            };
            // a code is masked for itself too when a link repeats it: `?code=482915`
            let had = |o: &str| o == v || (r.name != "login-code" && o.contains(v));
            if keep && !out.iter().any(|(_, o)| had(o)) {
                out.push((r.name, v.to_string()));
            }
        }
    }
    out
}

/// Rules for secrets that expire within minutes (a login code, a magic link): the index keeps
/// them, and reading masks them unless the mail is fresh and the owner allowed it (`mask`).
pub const SHORT_LIVED: &[&str] = &["login-code", "login-link"];

/// The text with every secret replaced by `[redacted:<rule>]`. Borrowed when
/// nothing matched, which is nearly always.
pub fn redact(text: &str) -> Cow<'_, str> {
    redact_except(text, &[])
}

/// `[secrets] reveal_codes_minutes` in the accounts file: a login code or link in mail younger
/// than this reaches the agent, so it can finish a sign-in without the owner. 0 (the default):
/// never.
pub fn reveal_minutes() -> i64 {
    std::fs::read_to_string(crate::config_path())
        .ok()
        .and_then(|raw| toml::from_str::<toml::Value>(&raw).ok())
        .and_then(|v| v.get("secrets")?.get("reveal_codes_minutes")?.as_integer())
        .unwrap_or(0)
}

/// `redact` for mail received at `date_ms`, read at `now_ms`, with `reveal` minutes allowed.
pub fn mask(text: &str, date_ms: i64, now_ms: i64, reveal: i64) -> Cow<'_, str> {
    redact_except(text, kept(now_ms - date_ms, reveal))
}

/// The rules left alone in mail of this age (ms), with `reveal` minutes allowed.
fn kept(age_ms: i64, reveal: i64) -> &'static [&'static str] {
    if reveal > 0 && age_ms < reveal * 60_000 {
        SHORT_LIVED
    } else {
        &[]
    }
}

/// Text of a letter received at `date_ms` as a reader may see it now: `mask` with today's clock
/// and the owner's setting. For every way out of the index that is not a search hit.
pub fn masked(text: &str, date_ms: i64) -> String {
    mask(
        text,
        date_ms,
        chrono::Utc::now().timestamp_millis(),
        reveal_once(),
    )
    .into_owned()
}

/// What a letter holds that may not be shown, less the rules in `keep`.
pub(crate) struct Known {
    keep: &'static [&'static str],
    found: Vec<(&'static str, String)>,
}

impl Known {
    pub(crate) fn of(subject: &str, body: &str, keep: &'static [&'static str]) -> Self {
        // the subject is the line above the body
        let mut found = secrets_in(&format!("{subject}\n{body}"), keep);
        if !keep.contains(&"login-code")
            && (CODE_SUBJECT.is_match(subject)
                || YOUR_CODE
                    .find(subject)
                    .is_some_and(|m| !OTHER_CODE.is_match(m.as_str())))
            && let Some(c) = FIRST_NUMBER.captures(body)
            && !is_year(&c[1])
        {
            found.push(("login-code", c[1].to_string()));
        }
        Self { keep, found }
    }

    /// Mask a field of the letter, which alone may not show what it holds (`482915` is a code
    /// because the rest of the letter says so). A secret without a digit goes by the field's own
    /// words only: after `password:` a form has `Login`, or any word.
    pub(crate) fn hide_in(&self, field: &str) -> String {
        hide(field, secrets_in(field, self.keep), self.with_digits())
    }

    /// `hide_in` for the snippet, the one field that is cut short: it can end inside a secret.
    pub(crate) fn hide_in_snippet(&self, snippet: &str) -> String {
        let mut text = self.hide_in(snippet);
        for (rule, v) in self.with_digits() {
            let ends = |i: &usize| {
                v.is_char_boundary(*i)
                    && text.ends_with(&v[..*i])
                    && stands_alone(&text, text.len() - i, text.len())
            };
            if let Some(i) = (4..v.len()).rev().find(ends) {
                text.truncate(text.len() - i);
                text.push_str(&format!("[redacted:{rule}]"));
            }
        }
        text
    }

    fn with_digits(&self) -> impl Iterator<Item = &(&'static str, String)> {
        self.found.iter().filter(|(_, v)| DIGIT.is_match(v))
    }
}

/// Mask what a search hit or a thread shows of a letter with this body, as its age allows now.
/// True when the letter holds a secret. A masked file name is no loss: `attach` finds a file by
/// its number in Gmail's own list.
pub(crate) fn mask_letter(
    o: &mut serde_json::Map<String, serde_json::Value>,
    body: &str,
    date_ms: i64,
) -> bool {
    let age = chrono::Utc::now().timestamp_millis() - date_ms;
    let subject = o.get("subject").and_then(|s| s.as_str()).unwrap_or("");
    let known = Known::of(subject, body, kept(age, reveal_once()));
    for k in ["from", "subject", "snippet", "attachments", "body"] {
        if let Some(text) = o.get(k).and_then(|v| v.as_str()) {
            let text = match k {
                "snippet" => known.hide_in_snippet(text),
                _ => known.hide_in(text),
            };
            o.insert(k.into(), text.into());
        }
    }
    !known.found.is_empty()
}

/// The subject of an indexed letter for a list that does not show the letter itself, masked by
/// what the whole letter says: `482915` alone is a number, and a code above `Your code is 482915`.
pub(crate) fn masked_subject(
    db: &rusqlite::Connection,
    account: &str,
    id: &str,
    subject: &str,
    date_ms: i64,
) -> rusqlite::Result<String> {
    let age = chrono::Utc::now().timestamp_millis() - date_ms;
    subject_without(db, account, id, subject, kept(age, reveal_once()))
}

/// A correspondent's name for a model server: a sender can carry a code in it, and no name needs
/// a number that long.
pub(crate) fn name_for_model(name: &str) -> String {
    static RUN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d{4,}").expect("static regex"));
    RUN.replace_all(name, "[number]").into_owned()
}

/// `masked_subject` for a model server, which gets no code however fresh.
pub(crate) fn subject_for_model(
    db: &rusqlite::Connection,
    account: &str,
    id: &str,
    subject: &str,
) -> rusqlite::Result<String> {
    subject_without(db, account, id, subject, &[])
}

/// What lasts was masked when the letter was indexed, so its text is read only for a subject that
/// can hold a login code: one with a run of four digits.
fn subject_without(
    db: &rusqlite::Connection,
    account: &str,
    id: &str,
    subject: &str,
    keep: &'static [&'static str],
) -> rusqlite::Result<String> {
    static RUN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d{4}").expect("static regex"));
    if !RUN.is_match(subject) {
        return Ok(redact_except(subject, keep).into_owned());
    }
    let body: String = db.query_row(
        "SELECT fts.body FROM messages m JOIN fts ON fts.rowid = m.rowid \
         WHERE m.account = ? AND m.id = ?",
        [account, id],
        |r| r.get(0),
    )?;
    Ok(Known::of(subject, &body, keep).hide_in(subject))
}

/// `reveal_minutes`, read once per process.
pub(crate) fn reveal_once() -> i64 {
    static R: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    *R.get_or_init(reveal_minutes)
}

/// Make a SQLite file, and the two that ride beside it, readable by the owner alone: it holds
/// the text of every letter. Created here when missing, since SQLite would use the umask and
/// gives the side files the mode of the main one. A file system without modes is left as it is.
pub fn owner_only(db: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut new = std::fs::OpenOptions::new();
        let _ = new.write(true).create_new(true).mode(0o600).open(db);
        for side in ["", "-wal", "-shm"] {
            let mut file = db.as_os_str().to_owned();
            file.push(side);
            let _ = std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600));
        }
    }
    #[cfg(not(unix))]
    let _ = db;
}

/// `redact`, leaving the rules in `keep` alone.
pub fn redact_except<'a>(text: &'a str, keep: &[&str]) -> Cow<'a, str> {
    let hits = secrets_in(text, keep);
    if hits.is_empty() {
        return Cow::Borrowed(text);
    }
    Cow::Owned(hide(text, hits, std::iter::empty()))
}

fn secrets_in(text: &str, keep: &[&str]) -> Vec<(&'static str, String)> {
    let mut hits = find(text);
    hits.retain(|(rule, _)| !keep.contains(rule));
    hits
}

/// Mask `own`, found in this text, and `known`, found elsewhere in the letter: a known value
/// counts only where it stands alone, as a code does (`1234` is no part of order 5512345).
fn hide<'a>(
    text: &str,
    own: Vec<(&'static str, String)>,
    known: impl Iterator<Item = &'a (&'static str, String)>,
) -> String {
    let own = own.iter().map(|(rule, v)| (rule, v, *rule == "login-code"));
    let mut hits: Vec<_> = own.chain(known.map(|(rule, v)| (rule, v, true))).collect();
    // Longest first, so a key inside a longer match is not half-replaced.
    hits.sort_by_key(|h| std::cmp::Reverse(h.1.len()));
    let mut out = text.to_string();
    for (rule, v, alone) in hits {
        let mut masked = String::new();
        let mut from = 0;
        for (at, _) in out.match_indices(v.as_str()) {
            let end = at + v.len();
            if !alone || stands_alone(&out, at, end) {
                masked.push_str(&out[from..at]);
                masked.push_str(&format!("[redacted:{rule}]"));
                from = end;
            }
        }
        masked.push_str(&out[from..]);
        out = masked;
    }
    out
}

/// Whether `text[at..end]` is not a piece of a longer word or number.
fn stands_alone(text: &str, at: usize, end: usize) -> bool {
    let inside = |i: usize| {
        let (before, after) = (text[..i].chars().next_back(), text[i..].chars().next());
        before.is_some_and(char::is_alphanumeric) && after.is_some_and(char::is_alphanumeric)
    };
    !inside(at) && !inside(end)
}

#[cfg(test)]
mod tests {
    use super::redact;

    #[test]
    fn every_token_format_is_redacted_whole() {
        for (text, rule) in [
            ("key AKIAZ7Q3LMN4PQR8STUV here", "aws-access-key"),
            ("ghp_abcdefghijklmnopqrstuvwxyz0123456789AB", "github-token"),
            ("sk_live_abcdefghijklmnopqrstuv", "stripe-live-key"),
            ("xoxb-1234567890-abcdefghij", "slack-token"),
            ("sk-ant-api03-abcdefghijklmnopqrstuvwxyz", "anthropic-key"),
            ("sk-proj-abcdefghijklmnopqrstuvwxyz0123456789", "openai-key"),
            ("AIzaSyA1234567890abcdefghijklmnopqrstuv", "google-api-key"),
            ("hf_abcdefghijklmnopqrstuvwxyz01234567", "huggingface-token"),
            (
                "bot 123456789:AAabcdefghijklmnopqrstuvwxyz0123456 ok",
                "telegram-bot-token",
            ),
            ("eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.abcdefghijklmnop", "jwt"),
        ] {
            let out = redact(text);
            assert!(out.contains(&format!("[redacted:{rule}]")), "{rule}: {out}");
        }
    }

    #[test]
    fn an_assignment_keeps_its_name_and_loses_its_value() {
        assert_eq!(
            redact("export OPENAI_API_KEY=abcd1234EFGH5678"),
            "export OPENAI_API_KEY=[redacted:env-secret]"
        );
        assert_eq!(
            redact("password: Hunter2hunter"),
            "password: [redacted:password]"
        );
        assert_eq!(
            redact("postgres://admin:s3cretPass@db.example.com:5432/app"),
            "postgres://admin:[redacted:dsn-password]@db.example.com:5432/app"
        );
    }

    #[test]
    fn a_private_key_block_goes_whole() {
        let text = "before\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\nafter";
        assert_eq!(redact(text), "before\n[redacted:private-key-block]\nafter");
    }

    #[test]
    fn placeholders_documentation_keys_and_prose_are_left_alone() {
        for text in [
            "Run the agent in a sandbox; the token budget is 4096.",
            "Set OPENAI_API_KEY in your shell, never in the repo.",
            "OPENAI_API_KEY=your-key-goes-here and API_TOKEN=${{ secrets.TOKEN }}",
            "AWS docs use AKIAIOSFODNN7EXAMPLE as the sample key",
            "password: changeme123 and PASSWORD=xxxxxxxxxxxx",
            "postgres://user:<password>@localhost/db",
            "OAUTH_TOKEN_URL = \"https://api.producthunt.com/v2/oauth/token\"",
            "sk-proj-abcdefghijklmnopqrstuvwxyzabcdefgh has no digit, so it is not a key",
            "песочница для агента на маке",
        ] {
            assert_eq!(redact(text), text);
        }
    }

    #[test]
    fn token_links_jwts_and_aws_pairs_are_masked() {
        // built at run time so no scanner mistakes the fixtures for leaked keys
        let jwt = format!("eyJhbGciOiJIUzI1NiJ9{}abcdefghijklmnop", '.');
        let reset = format!("https://accounts.example.com/reset?token={jwt}");
        let out = redact(&reset);
        assert!(!out.contains("abcdefghijklmnop"), "{out}");
        let magic = "https://app.example.com/magic?code=Zx81Kq0pLmN2vB7c";
        let out = redact(magic);
        assert!(!out.contains("Zx81Kq0pLmN2vB7c"), "{out}");
        let out = redact(&format!("header {jwt} sent")).into_owned();
        assert_eq!(out, "header [redacted:jwt] sent");
        let id = ["AKIA", "Z7QX4MRT2LWN8PKD"].concat();
        let secret = ["k3Jd9fQ2/xLm8Vb1", "Rt7Yp0Zs4Hc6Gn5Wq9Ea+Uo2"].concat();
        for text in [
            format!("id {id}\nsecret {secret}\n"),
            format!("aws_secret_access_key = {secret}"),
        ] {
            let out = redact(&text);
            assert!(!out.contains(&secret), "{out}");
        }
        assert!(!redact(&format!("{id}:{secret}")).contains(&id));
        // the AWS documentation pair stays: it is published on purpose
        let docs = [
            "AKIAIOSFODNN7",
            "EXAMPLE wJalrXUtnFEMI/K7MDENG/bPxRfiCY",
            "EXAMPLEKEY",
        ]
        .concat();
        assert_eq!(redact(&docs), docs);
        // a word in ?code= is a promo code, not a credential; short values stay
        for text in [
            "https://shop.example.com/cart?code=WINTERSALE",
            "https://maps.example.com/?key=abc",
            "https://x.com/search?hash=tag",
        ] {
            assert_eq!(redact(text), text);
        }
    }

    #[test]
    fn redaction_is_idempotent() {
        let once =
            redact("API_TOKEN=abcdEFGH12345678 and sk-proj-abcdefghijklmnopqrstuvwxyz0123456789")
                .into_owned();
        assert!(
            once.contains("[redacted:env-secret]") && once.contains("[redacted:openai-key]"),
            "{once}"
        );
        assert_eq!(redact(&once), once);
    }

    #[test]
    fn mail_secrets_are_masked() {
        for (text, gone) in [
            (
                "Your verification code is 482915. It expires in 10 minutes.",
                "482915",
            ),
            ("Ваш код подтверждения: 7731", "7731"),
            ("Doğrulama kodunuz: 553201", "553201"),
            (
                "Reset it here: https://app.example.io/reset-password?token=Zx81kQmP0aLr7TbV2nYw9sEe",
                "Zx81kQmP0aLr7TbV2nYw9sEe",
            ),
            (
                "Card 4111 1111 1111 1111 was charged",
                "4111 1111 1111 1111",
            ),
            ("логин: rustam, пароль: qwer1234", "qwer1234"),
            ("Şifre: Ab12cd", "Ab12cd"),
        ] {
            let out = redact(text);
            assert!(!out.contains(gone), "{text} -> {out}");
        }
    }

    #[test]
    fn a_code_below_the_line_that_names_it_is_masked() {
        for text in [
            "Your code is:\n\n482915\n\nThe ibis.",
            "Your verification code\r\n\r\n  482915  \r\nThe ibis.",
            "Your verification code is\n482915. It expires in 10 minutes.",
            "Enter this code:\n**482915** to log in",
            "Your code\n482915 (valid for 10 minutes)",
            "Ваш код подтверждения\n482915",
            "Your verification code\n\nUse 482915 to sign in.",
            "Код для входа\n\nВведите 482915 на сайте",
            // the link repeats it
            "Your code is 482915, or open https://x.example/verify?code=482915&t=Zx81kQmP0aLr7TbV2nYw9sEe",
            // and a longer number does not lose a piece to it
            "Order 14829155. Your code is 482915.",
        ] {
            let out = redact(text);
            assert!(
                !out.contains(" 482915") && !out.contains("\n482915"),
                "{out}"
            );
            assert!(
                !out.contains("*482915") && out.contains("[redacted:login-code]"),
                "{out}"
            );
            assert_eq!(text.contains("14829155"), out.contains("14829155"), "{out}");
        }
    }

    #[test]
    fn a_subject_that_brings_a_code_says_so() {
        let shown = |subject: &str, body: &str| super::Known::of(subject, body, &[]).hide_in(body);
        for subject in [
            "Your login code",
            "Your PIN",
            "Your code",
            "Your Acme code",
            "Your code for Booking.com",
            "OTP",
            "Ваш код",
            "Код для входа",
        ] {
            assert!(
                !shown(subject, "482915 is it.").contains("482915"),
                "{subject}"
            );
        }
        for (subject, body) in [
            (
                "Domain verification for acme.com",
                "Invoice 48213 is attached.",
            ),
            (
                "Your code review is ready",
                "10000 lines changed in this release.",
            ),
            ("Your discount code", "Save 5000 on it."),
            ("Pin this: the offsite", "Room 4021."),
        ] {
            assert_eq!(shown(subject, body), body, "{subject}");
        }
    }

    #[test]
    fn a_code_in_the_name_of_the_sender_is_masked() {
        let hit = serde_json::json!({"from": "482915 <a@x.org>", "subject": "Hello"});
        let mut hit = hit.as_object().unwrap().clone();
        assert!(super::mask_letter(&mut hit, "Your code is 482915.", 0));
        assert_eq!(hit["from"], "[redacted:login-code] <a@x.org>");
    }

    #[test]
    fn ordinary_mail_numbers_stay() {
        for text in [
            "How the team ships code\n\n10000 people came.",
            "Attached is the code\nreport 20481.pdf",
            "Attached is the code\n20481.pdf",
            "Promo code valid until 2026, order 1234567890123 shipped",
            "Your password must be at least 8 characters",
            "Tracking 1234 5678 9012 3456 is on its way",
            "https://dev.to/someone/designing-a-cross-platform-auth-visualizer-in-rust-2365",
            "See https://example.com/blog/how-to-login-faster for tips",
        ] {
            assert_eq!(redact(text), text);
        }
    }
}
