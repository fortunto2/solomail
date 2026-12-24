//! Gmail API with one OAuth scope per access token. The refresh token lives in
//! the OS keystore, the access token only in memory. Reuse the gws OAuth client.

use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde_json::Value;

use super::Account;
use super::sync::Gmail;

pub const SCOPE: &str = "https://www.googleapis.com/auth/gmail.readonly";
/// The fallback for a token imported from gws, whose grant has gmail.modify
/// but not gmail.readonly: Google narrows only to scopes granted verbatim.
/// Writes always request this scope directly.
const MODIFY: &str = "https://www.googleapis.com/auth/gmail.modify";
const API: &str = "https://gmail.googleapis.com/gmail/v1/users/me";
const KEYCHAIN_SERVICE: &str = "solomail";

/// The installed-app OAuth client from gws's config dir.
pub struct Client {
    id: String,
    secret: String,
    auth_uri: String,
    token_uri: String,
}

impl Client {
    pub fn load(acct: &Account) -> Result<Self> {
        let path = acct.gws_dir.join("client_secret.json");
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("no OAuth client at {}", path.display()))?;
        let v: Value = serde_json::from_str(&raw)?;
        let c = v.get("installed").or_else(|| v.get("web")).unwrap_or(&v);
        let field = |k: &str| c[k].as_str().unwrap_or("").to_string();
        let client = Self {
            id: field("client_id"),
            secret: field("client_secret"),
            auth_uri: Some(field("auth_uri"))
                .filter(|u| !u.is_empty())
                .unwrap_or_else(|| "https://accounts.google.com/o/oauth2/auth".into()),
            token_uri: Some(field("token_uri"))
                .filter(|u| !u.is_empty())
                .unwrap_or_else(|| "https://oauth2.googleapis.com/token".into()),
        };
        if client.id.is_empty() || client.secret.is_empty() {
            bail!("{} has no client_id/client_secret", path.display());
        }
        Ok(client)
    }
}

/// The one HTTP client setup: a whole-call timeout, and statuses left for the caller to read.
pub(crate) fn http(secs: u64) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(secs)))
        .http_status_as_error(false)
        .build()
        .into()
}

/// The longest one Gmail request may take.
const REQUEST: Duration = Duration::from_secs(60);

fn agent() -> ureq::Agent {
    http(REQUEST.as_secs())
}

// ---- The refresh token, in the OS keystore (see keystore.rs) ------------------

/// The stored refresh token, None when there is none.
pub fn keychain_get(account: &str) -> Result<Option<String>> {
    crate::keystore::backend()?.get(KEYCHAIN_SERVICE, Some(account))
}

/// Store a refresh token: on stdin or into a 0600 file, never argv.
pub fn keychain_set(account: &str, token: &str) -> Result<()> {
    crate::keystore::backend()?.set(
        KEYCHAIN_SERVICE,
        account,
        &format!("solomail {account}"),
        token,
    )
}

// ---- OAuth login -------------------------------------------------------------

pub(crate) fn pct(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn unpct(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let hex = std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_param(url: &str, key: &str) -> Option<String> {
    let q = url.split_once('?')?.1;
    q.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == key).then(|| unpct(v))
    })
}

pub(crate) fn random_state() -> String {
    let mut buf = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = std::io::Read::read_exact(&mut f, &mut buf);
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// The browser consent for one account: a loopback redirect on 127.0.0.1, the
/// code exchanged for a refresh token, the token into the Keychain. Returns the
/// mailbox address the token reads.
/// `write` requests gmail.modify instead of gmail.readonly.
pub fn login(acct: &Account, write: bool) -> Result<String> {
    let want = if write { MODIFY } else { SCOPE };
    let client = Client::load(acct)?;
    let server = tiny_http::Server::http("127.0.0.1:0")
        .map_err(|e| anyhow::anyhow!("cannot listen on 127.0.0.1: {e}"))?;
    let port = server
        .server_addr()
        .to_ip()
        .map(|a| a.port())
        .context("no loopback port")?;
    let redirect = format!("http://127.0.0.1:{port}");
    let state = random_state();
    let mut url = format!(
        "{}?client_id={}&redirect_uri={}&response_type=code&scope={}&access_type=offline&prompt=consent&state={}",
        client.auth_uri,
        pct(&client.id),
        pct(&redirect),
        pct(want),
        state
    );
    if let Some(e) = &acct.email {
        url.push_str(&format!("&login_hint={}", pct(e)));
    }
    eprintln!(
        "Opening the browser for {} ({}). If it does not open:\n{url}\n",
        acct.name,
        want.rsplit('/').next().unwrap_or(want)
    );
    let _ = Command::new("open").arg(&url).status();
    let code = loop {
        let req = server
            .recv_timeout(Duration::from_secs(300))?
            .context("no answer from the browser in 5 minutes")?;
        let path = req.url().to_string();
        if !path.contains("state=") && !path.contains("error=") {
            let _ = req.respond(tiny_http::Response::empty(404));
            continue;
        }
        let page = |msg: &str| {
            tiny_http::Response::from_string(format!("<h3>solomail: {msg}</h3>")).with_header(
                "Content-Type: text/html; charset=utf-8"
                    .parse::<tiny_http::Header>()
                    .expect("static header"),
            )
        };
        if let Some(err) = query_param(&path, "error") {
            let _ = req.respond(page("login refused"));
            bail!("Google refused the login: {err}");
        }
        if query_param(&path, "state").as_deref() != Some(state.as_str()) {
            let _ = req.respond(page("state mismatch, try again"));
            bail!("OAuth state mismatch");
        }
        let _ = req.respond(page("done, you can close this tab"));
        break query_param(&path, "code").context("no code in the redirect")?;
    };
    let mut resp = agent().post(&client.token_uri).send_form([
        ("code", code.as_str()),
        ("client_id", client.id.as_str()),
        ("client_secret", client.secret.as_str()),
        ("redirect_uri", redirect.as_str()),
        ("grant_type", "authorization_code"),
    ])?;
    let status = resp.status().as_u16();
    let v: Value = resp.body_mut().read_json().unwrap_or(Value::Null);
    if status != 200 {
        bail!("token exchange failed ({status}): {}", v["error"]);
    }
    let granted = v["scope"].as_str().unwrap_or("");
    if granted.split_whitespace().any(|s| s != want) {
        bail!("Google granted more than asked ({granted}); not storing it");
    }
    let refresh = v["refresh_token"]
        .as_str()
        .context("Google sent no refresh token")?;
    let api = Google::new(&client, refresh.to_string(), &acct.name);
    let email = api.profile()?["emailAddress"]
        .as_str()
        .unwrap_or("")
        .to_lowercase();
    if let Some(want) = &acct.email
        && !want.eq_ignore_ascii_case(&email)
    {
        bail!(
            "signed in as {email}, but account {} is {want}; nothing stored",
            acct.name
        );
    }
    keychain_set(&acct.name, refresh)?;
    Ok(email)
}

/// Take the refresh token gws already holds for this account (`gws auth
/// export --unmasked`, piped straight in, never printed) instead of a browser
/// consent. Its grant is wider (Drive, Calendar, gmail.modify), so every access
/// token made from it is narrowed at refresh time to gmail.readonly, or to
/// gmail.modify alone when the grant lacks readonly (see `Google::token`).
pub fn login_from_gws(acct: &Account) -> Result<String> {
    let client = Client::load(acct)?;
    let out = Command::new("gws")
        .args(["auth", "export", "--unmasked"])
        .env("GOOGLE_WORKSPACE_CLI_CONFIG_DIR", &acct.gws_dir)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .context("running gws auth export")?;
    if !out.status.success() {
        bail!(
            "gws auth export failed for {}: is gws logged in there?",
            acct.gws_dir.display()
        );
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    let json = raw.find('{').map_or("", |i| &raw[i..]);
    let v: Value = serde_json::from_str(json).context("gws auth export did not print JSON")?;
    if v["client_id"].as_str() != Some(client.id.as_str()) {
        bail!(
            "gws holds a token for another OAuth client than {}/client_secret.json; nothing stored",
            acct.gws_dir.display()
        );
    }
    let refresh = v["refresh_token"]
        .as_str()
        .filter(|t| !t.is_empty())
        .context("gws holds no refresh token")?;
    let api = Google::new(&client, refresh.to_string(), &acct.name);
    let email = api.profile()?["emailAddress"]
        .as_str()
        .unwrap_or("")
        .to_lowercase();
    if let Some(want) = &acct.email
        && !want.eq_ignore_ascii_case(&email)
    {
        bail!(
            "gws for {} is signed in as {email}, not {want}; nothing stored",
            acct.name
        );
    }
    keychain_set(&acct.name, refresh)?;
    Ok(email)
}

// ---- The API -------------------------------------------------------------------

pub struct Google {
    agent: ureq::Agent,
    account: String,
    id: String,
    secret: String,
    token_uri: String,
    refresh: String,
    query: Option<String>,
    access: Mutex<Option<(String, Instant)>>,
    /// The scope access tokens are narrowed to: SCOPE, or MODIFY once Google
    /// answered invalid_scope for SCOPE.
    scope: Mutex<&'static str>,
    /// Where the API is: `API`, or a test's server.
    api: String,
    /// When every request has to be over, however many there are (see `finish_within`).
    deadline: Mutex<Option<Instant>>,
}

/// On the error of a submission Gmail may have taken: it left here, and no answer to trust
/// came back. An error without this mark means Gmail did not take it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct MaybeSubmitted;

impl std::fmt::Display for MaybeSubmitted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Gmail may have taken the submission")
    }
}

/// Whether a request failed before a connection existed, so nothing of it left.
fn never_left(e: &ureq::Error) -> bool {
    use std::io::ErrorKind::{
        AddrNotAvailable, ConnectionRefused, HostUnreachable, NetworkUnreachable,
    };
    match e {
        ureq::Error::HostNotFound
        | ureq::Error::ConnectionFailed
        | ureq::Error::Timeout(ureq::Timeout::Resolve | ureq::Timeout::Connect) => true,
        ureq::Error::Io(e) => matches!(
            e.kind(),
            ConnectionRefused | HostUnreachable | NetworkUnreachable | AddrNotAvailable
        ),
        _ => false,
    }
}

impl Google {
    fn new(c: &Client, refresh: String, account: &str) -> Self {
        Self {
            agent: agent(),
            account: account.to_string(),
            id: c.id.clone(),
            secret: c.secret.clone(),
            token_uri: c.token_uri.clone(),
            refresh,
            query: None,
            access: Mutex::new(None),
            scope: Mutex::new(SCOPE),
            api: API.into(),
            deadline: Mutex::new(None),
        }
    }

    /// Give every request from now on, retries included, `limit` in all.
    pub(crate) fn finish_within(&self, limit: Duration) {
        *self.deadline.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now() + limit);
    }

    /// The time the next request may take; an error when the deadline has passed.
    fn left(&self) -> Result<Duration> {
        let deadline = *self.deadline.lock().unwrap_or_else(|e| e.into_inner());
        let Some(end) = deadline else {
            return Ok(REQUEST);
        };
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            bail!("Gmail did not answer in the time allowed");
        }
        Ok(left.min(REQUEST))
    }

    /// Wait before a retry. False, at once, when the deadline would leave it no time.
    fn pause(&self, millis: u64) -> bool {
        let wait = Duration::from_millis(millis);
        let fits = self.left().is_ok_and(|left| left > wait);
        if fits {
            std::thread::sleep(wait);
        }
        fits
    }

    /// Have an access token in hand, so that a submission starts with the submission.
    pub(crate) fn ready(&self) -> Result<()> {
        self.token(false).map(drop)
    }

    /// The account's API, from its Keychain token.
    pub fn connect(acct: &Account) -> Result<Self> {
        if let Some(host) = &acct.imap {
            anyhow::bail!("{} is an IMAP box ({host}), not Gmail", acct.name);
        }
        if let Some(url) = &acct.mailroom {
            anyhow::bail!(
                "{} is a Mailroom inbox ({url}), read-only: nothing changes there",
                acct.name
            );
        }
        let client = Client::load(acct)?;
        let refresh = keychain_get(&acct.name)?.with_context(|| {
            format!(
                "no token for {0}: run `solomail login --account {0}` once",
                acct.name
            )
        })?;
        let mut api = Self::new(&client, refresh, &acct.name);
        api.query = acct.query.clone();
        Ok(api)
    }

    /// The same account, with access tokens narrowed to gmail.modify for writes.
    pub fn connect_write(acct: &Account) -> Result<Self> {
        let api = Self::connect(acct)?;
        *api.scope.lock().unwrap_or_else(|e| e.into_inner()) = MODIFY;
        Ok(api)
    }

    fn needs_write(&self) -> anyhow::Error {
        anyhow::anyhow!(
            "read-only token: gmail.modify required. Run `solomail login --account {} --write`",
            self.account
        )
    }

    fn token(&self, force: bool) -> Result<String> {
        let mut slot = self.access.lock().unwrap_or_else(|e| e.into_inner());
        if !force
            && let Some((t, until)) = slot.as_ref()
            && Instant::now() < *until
        {
            return Ok(t.clone());
        }
        let mut scope = self.scope.lock().unwrap_or_else(|e| e.into_inner());
        let v = loop {
            let req = self.agent.post(&self.token_uri).config();
            let mut resp = req.timeout_global(Some(self.left()?)).build().send_form([
                ("client_id", self.id.as_str()),
                ("client_secret", self.secret.as_str()),
                ("refresh_token", self.refresh.as_str()),
                ("grant_type", "refresh_token"),
                // Narrow every access token to one Gmail scope, whatever the
                // refresh token was granted (one imported from gws carries more).
                ("scope", *scope),
            ])?;
            let status = resp.status().as_u16();
            let v: Value = resp.body_mut().read_json().unwrap_or(Value::Null);
            if v["access_token"].is_string() {
                break v;
            }
            if v["error"] == "invalid_scope" {
                if *scope == MODIFY {
                    return Err(self.needs_write());
                }
                *scope = MODIFY;
                continue;
            }
            bail!(
                "token refresh failed ({status}: {}); run `solomail login` again",
                v["error"]
            );
        };
        let t = v["access_token"].as_str().unwrap_or_default();
        let granted = v["scope"].as_str().unwrap_or(*scope);
        if *scope == MODIFY && granted.trim() == SCOPE {
            return Err(self.needs_write());
        }
        if granted.split_whitespace().any(|s| s != *scope) {
            bail!(
                "Google issued an access token beyond {} ({granted}); refusing it",
                *scope
            );
        }
        let ttl = v["expires_in"].as_u64().unwrap_or(3600).saturating_sub(120);
        *slot = Some((t.to_string(), Instant::now() + Duration::from_secs(ttl)));
        Ok(t.to_string())
    }

    /// GET `path` under users/me. None on 404; retries rate limits and 5xx with
    /// backoff, and a 401 once with a fresh token.
    fn get_json(&self, path: &str, query: &[(&str, &str)]) -> Result<Option<Value>> {
        self.call(None, path, query)
    }

    /// POST `body` to `path` under users/me; Null for an empty answer (204).
    fn post_json(&self, path: &str, body: &Value) -> Result<Option<Value>> {
        self.call(Some(body), path, &[])
    }

    fn call(
        &self,
        body: Option<&Value>,
        path: &str,
        query: &[(&str, &str)],
    ) -> Result<Option<Value>> {
        // A timeout or 5xx can follow a successful submission. Replaying it
        // could deliver the same mail twice or create a second draft.
        let replayable = !matches!(path, "messages/send" | "drafts" | "drafts/send");
        let unsure = |e: anyhow::Error| {
            if replayable {
                e
            } else {
                e.context(MaybeSubmitted)
            }
        };
        let mut force = false;
        // Gmail's last answer that led to a retry: a later timeout alone would hide it.
        let mut refused = None;
        let after = |e: anyhow::Error, refused: Option<anyhow::Error>| match refused {
            Some(said) => e.context(said),
            None => e,
        };
        for attempt in 0..6u32 {
            let url = format!("{}/{path}", self.api);
            let ready = self.token(force).and_then(|t| Ok((t, self.left()?)));
            let (token, left) = match ready {
                Ok(ready) => ready,
                Err(e) => return Err(after(e, refused)),
            };
            let sent = match body {
                None => {
                    let mut req = self
                        .agent
                        .get(&url)
                        .config()
                        .timeout_global(Some(left))
                        .build()
                        .header("Authorization", format!("Bearer {token}"));
                    for (k, v) in query {
                        req = req.query(*k, *v);
                    }
                    req.call()
                }
                Some(b) => {
                    let req = self
                        .agent
                        .post(&url)
                        .config()
                        .timeout_global(Some(left))
                        // Below the whole limit, so a connection never made reads as one.
                        .timeout_connect(Some(left / 2))
                        .build()
                        .header("Authorization", format!("Bearer {token}"));
                    if b.is_null() {
                        req.send_empty()
                    } else {
                        req.send_json(b)
                    }
                }
            };
            let mut resp = match sent {
                Ok(r) => r,
                // A dropped connection or a timeout: the same backoff as a 5xx.
                Err(e) if replayable => {
                    if attempt < 5 && self.pause(500 << attempt) {
                        continue;
                    }
                    let e = self.left().err().unwrap_or_else(|| e.into());
                    return Err(after(e, refused));
                }
                Err(e) if never_left(&e) => return Err(e.into()),
                Err(e) => return Err(unsure(e.into())),
            };
            let status = resp.status().as_u16();
            match status {
                200 | 204 => {
                    let text = resp
                        .body_mut()
                        .with_config()
                        .limit(64 * 1024 * 1024)
                        .read_to_string()
                        .map_err(|e| unsure(e.into()))?;
                    return Ok(Some(if text.trim().is_empty() {
                        Value::Null
                    } else {
                        serde_json::from_str(&text).map_err(|e| unsure(e.into()))?
                    }));
                }
                404 => return Ok(None),
                401 if !force => {
                    force = true;
                    continue;
                }
                _ => {}
            }
            let text = resp.body_mut().read_to_string().unwrap_or_default();
            if status == 403 && text.to_ascii_lowercase().contains("insufficient") {
                return Err(self.needs_write());
            }
            let retry = status == 429
                || status >= 500
                || (status == 403 && text.to_lowercase().contains("ratelimit"));
            let short: String = text.chars().take(300).collect();
            let e = anyhow::anyhow!("Gmail API {path}: HTTP {status}: {short}");
            if replayable && retry && attempt < 5 && self.pause(1000 << attempt) {
                refused = Some(e);
                continue;
            }
            // A 4xx is Gmail's no. After anything else the submission may have gone through.
            return Err(if (400..500).contains(&status) {
                e
            } else {
                unsure(e)
            });
        }
        bail!("Gmail API {path}: gave up after retries")
    }

    fn must(&self, path: &str, query: &[(&str, &str)]) -> Result<Value> {
        self.get_json(path, query)?
            .with_context(|| format!("Gmail API {path}: 404"))
    }

    pub(crate) fn send_as(&self) -> Result<Value> {
        self.must("settings/sendAs", &[])
    }

    pub(crate) fn thread_headers(&self, id: &str) -> Result<Value> {
        self.must(
            &format!("threads/{}", pct(id)),
            &[
                ("format", "metadata"),
                ("metadataHeaders", "Subject"),
                ("metadataHeaders", "Message-ID"),
                ("metadataHeaders", "References"),
                ("metadataHeaders", "In-Reply-To"),
                ("metadataHeaders", "From"),
                ("metadataHeaders", "Reply-To"),
                ("metadataHeaders", "To"),
                ("metadataHeaders", "Cc"),
                ("metadataHeaders", "Date"),
            ],
        )
    }

    /// A message with its whole MIME tree (`format=full`), for its attachment parts.
    pub(crate) fn message_full(&self, id: &str) -> Result<Value> {
        self.must(&format!("messages/{}", pct(id)), &[("format", "full")])
    }

    /// The bytes of one attachment (`messages.attachments.get`).
    pub(crate) fn attachment_data(&self, message_id: &str, attachment_id: &str) -> Result<Vec<u8>> {
        let v = self.must(
            &format!(
                "messages/{}/attachments/{}",
                pct(message_id),
                pct(attachment_id)
            ),
            &[],
        )?;
        crate::attach::decode_b64(v["data"].as_str().unwrap_or(""))
    }

    /// Send `message` or save it as a draft; the answer has an id. See `MaybeSubmitted`.
    pub(crate) fn submit(&self, message: Value, send: bool) -> Result<Value> {
        let (path, body) = submission(message, send);
        self.accepted(path, &body)
    }

    /// A draft as it is now: its id, and its message with the whole text in `raw`.
    pub(crate) fn draft(&self, id: &str) -> Result<Value> {
        self.get_json(&format!("drafts/{}", pct(id)), &[("format", "raw")])?
            .with_context(|| format!("no draft {id} in Gmail: deleted, or sent already"))
    }

    /// Send a draft as Gmail holds it.
    pub(crate) fn submit_draft(&self, id: &str) -> Result<Value> {
        self.accepted("drafts/send", &serde_json::json!({"id": id}))
    }

    fn accepted(&self, path: &str, body: &Value) -> Result<Value> {
        let answer = self
            .post_json(path, body)?
            .with_context(|| format!("Gmail API {path}: 404"))?;
        if answer["id"].as_str().is_none_or(str::is_empty) {
            return Err(anyhow::anyhow!("Gmail returned no id").context(MaybeSubmitted));
        }
        Ok(answer)
    }
}

fn submission(message: Value, send: bool) -> (&'static str, Value) {
    if send {
        ("messages/send", message)
    } else {
        ("drafts", serde_json::json!({"message": message}))
    }
}

impl Gmail for Google {
    fn profile(&self) -> Result<Value> {
        self.must("profile", &[])
    }

    fn labels(&self) -> Result<Value> {
        self.must("labels", &[])
    }

    fn list(&self, page: Option<&str>) -> Result<Value> {
        let mut q = vec![("maxResults", "500")];
        if let Some(p) = page {
            q.push(("pageToken", p));
        }
        if let Some(filter) = &self.query {
            q.push(("q", filter));
        }
        self.must("messages", &q)
    }

    fn get(&self, id: &str, minimal: bool) -> Result<Option<Value>> {
        let format = if minimal { "minimal" } else { "full" };
        self.get_json(&format!("messages/{id}"), &[("format", format)])
    }

    fn history(&self, start: u64, page: Option<&str>) -> Result<Option<Value>> {
        let start = start.to_string();
        let mut q = vec![("startHistoryId", start.as_str()), ("maxResults", "500")];
        if let Some(p) = page {
            q.push(("pageToken", p));
        }
        self.get_json("history", &q)
    }
}

impl crate::act::GmailWrite for Google {
    fn modify(&self, ids: &[String], add: &[&str], remove: &[&str]) -> Result<()> {
        for chunk in ids.chunks(1000) {
            let body =
                serde_json::json!({"ids": chunk, "addLabelIds": add, "removeLabelIds": remove});
            self.post_json("messages/batchModify", &body)?;
        }
        Ok(())
    }

    fn trash(&self, id: &str) -> Result<bool> {
        Ok(self
            .post_json(&format!("messages/{id}/trash"), &Value::Null)?
            .is_some())
    }

    fn untrash(&self, id: &str) -> Result<bool> {
        Ok(self
            .post_json(&format!("messages/{id}/untrash"), &Value::Null)?
            .is_some())
    }

    fn headers(&self, id: &str, names: &[&str]) -> Result<Vec<(String, String)>> {
        let mut q = vec![("format", "metadata")];
        for n in names {
            q.push(("metadataHeaders", n));
        }
        let v = self
            .get_json(&format!("messages/{id}"), &q)?
            .unwrap_or_default();
        Ok(v["payload"]["headers"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|h| {
                Some((
                    h["name"].as_str()?.to_string(),
                    h["value"].as_str()?.to_string(),
                ))
            })
            .collect())
    }
}

/// Gmail on a local port, for tests: each request goes to a closure that answers with a
/// status and a body, or None to hang up without an answer.
#[cfg(test)]
pub(crate) mod fake {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};

    use serde_json::{Value, json};

    use super::{Google, MODIFY};

    pub(crate) type Answer = Option<(u16, Value)>;
    pub(crate) type Seen = Arc<Mutex<Vec<(String, Value)>>>;

    /// An API client for a server that answers with `on("POST messages/send", body)`, and the
    /// requests it got. A 404 for "POST token" stands for a token as usual.
    pub(crate) fn gmail(
        on: impl Fn(&str, &Value) -> Answer + Send + Sync + 'static,
    ) -> (Google, Seen) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let seen = Seen::default();
        let (log, on) = (seen.clone(), Arc::new(on));
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (log, on) = (log.clone(), on.clone());
                std::thread::spawn(move || serve(stream, &log, &*on));
            }
        });
        let client = super::Client {
            id: "id".into(),
            secret: "secret".into(),
            auth_uri: String::new(),
            token_uri: format!("{base}/token"),
        };
        let mut api = Google::new(&client, "refresh".into(), "work");
        api.api = base;
        *api.scope.lock().unwrap() = MODIFY;
        (api, seen)
    }

    fn serve(mut stream: TcpStream, log: &Seen, on: &dyn Fn(&str, &Value) -> Answer) {
        let mut read = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        read.read_line(&mut line).unwrap();
        let mut words = line.split_whitespace();
        let method = words.next().unwrap_or("").to_string();
        let path = words.next().unwrap_or("").trim_start_matches('/');
        let what = format!("{method} {}", path.split('?').next().unwrap_or(""));
        let mut length = 0;
        loop {
            let mut h = String::new();
            read.read_line(&mut h).unwrap();
            let h = h.trim().to_ascii_lowercase();
            if h.is_empty() {
                break;
            }
            if let Some(n) = h.strip_prefix("content-length:") {
                length = n.trim().parse().unwrap();
            }
        }
        let mut body = vec![0; length];
        read.read_exact(&mut body).unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        let mut answer = on(&what, &body);
        if what == "POST token" && answer.as_ref().is_some_and(|a| a.0 == 404) {
            answer = Some((
                200,
                json!({"access_token":"t","expires_in":3600,"scope":MODIFY}),
            ));
        } else {
            log.lock().unwrap().push((what, body));
        }
        if let Some((status, body)) = answer {
            let body = body.to_string();
            let _ = write!(
                stream,
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_submission_gmail_may_have_taken_is_marked() {
        let mark = |on: fn(&str, &Value) -> Option<(u16, Value)>, send: bool| {
            let (api, _) = fake::gmail(on);
            let e = api
                .submit(serde_json::json!({"raw":"x"}), send)
                .unwrap_err();
            e.is::<MaybeSubmitted>()
        };
        for send in [true, false] {
            // Gmail's no, or no request at all.
            assert!(!mark(
                |w, _| Some((if w == "POST token" { 404 } else { 429 }, Value::Null)),
                send
            ));
            assert!(!mark(
                |w, _| Some((if w == "POST token" { 400 } else { 200 }, Value::Null)),
                send
            ));
            // It left, and no answer to trust came back.
            assert!(mark(
                |w, _| (w == "POST token").then_some((404, Value::Null)),
                send
            ));
            assert!(mark(
                |w, _| Some((if w == "POST token" { 404 } else { 503 }, Value::Null)),
                send
            ));
            assert!(mark(
                |w, _| Some((if w == "POST token" { 404 } else { 200 }, Value::Null)),
                send
            ));
        }
        let (mut api, _) = fake::gmail(|_, _| Some((404, Value::Null)));
        api.ready().unwrap();
        // Nothing listens there: the request never left.
        api.api = "http://127.0.0.1:1".into();
        assert!(
            !api.submit(Value::Null, true)
                .unwrap_err()
                .is::<MaybeSubmitted>()
        );
    }

    #[test]
    fn a_silent_server_ends_within_the_deadline() {
        let (api, _) = fake::gmail(|w, _| {
            if w != "POST token" {
                std::thread::sleep(Duration::from_secs(20));
            }
            Some((404, Value::Null))
        });
        api.finish_within(Duration::from_millis(700));
        let start = Instant::now();
        assert!(api.send_as().is_err());
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
        // A new allowance starts afresh.
        api.finish_within(Duration::from_secs(60));
        assert!(api.left().unwrap() > Duration::from_secs(50));
    }

    #[test]
    fn out_of_time_still_says_what_gmail_answered() {
        for (status, body) in [
            (503, "backendError"),
            (429, "slow down"),
            (403, "rateLimitExceeded"),
        ] {
            let (api, _) = fake::gmail(move |w, _| match w {
                "POST token" => Some((404, Value::Null)),
                _ => Some((status, body.into())),
            });
            api.finish_within(Duration::from_millis(700));
            let said = format!("{:#}", api.send_as().unwrap_err());
            assert!(
                said.contains(&format!("HTTP {status}")) && said.contains(body),
                "{said}"
            );
        }
        // One answer, then silence until the end.
        let asked = std::sync::atomic::AtomicBool::new(false);
        let (api, seen) = fake::gmail(move |w, _| {
            if w == "POST token" {
                return Some((404, Value::Null));
            }
            if asked.swap(true, std::sync::atomic::Ordering::SeqCst) {
                std::thread::sleep(Duration::from_secs(20));
            }
            Some((503, "backendError".into()))
        });
        api.finish_within(Duration::from_secs(3));
        let said = format!("{:#}", api.send_as().unwrap_err());
        assert!(
            said.contains("HTTP 503") && said.contains("in the time allowed"),
            "{said}"
        );
        assert_eq!(seen.lock().unwrap().len(), 1, "the second got no answer");
    }

    #[test]
    fn only_explicit_yes_delivers_the_message() {
        use crate::args::Args;
        let message = serde_json::json!({"threadId":"123","raw":"abc"});
        let args = Args::parse_send(&[]).unwrap();
        let (path, draft) = submission(message.clone(), args.on("yes"));
        assert_eq!(path, "drafts");
        assert_eq!(draft["message"], message);
        let args = Args::parse_send(&["--yes".into()]).unwrap();
        assert_eq!(
            submission(message.clone(), args.on("yes")),
            ("messages/send", message)
        );
        assert!(Args::parse_send(&["-y".into()]).is_err());
        assert!(Args::parse_send(&["--subject".into(), "--yes".into()]).is_err());
    }

    #[test]
    fn percent_round_trip_and_redirect_params() {
        assert_eq!(pct("a b/c"), "a%20b%2Fc");
        assert_eq!(unpct("4%2F0Ab-x"), "4/0Ab-x");
        let url = "/?state=abc&code=4%2F0AQ&scope=x";
        assert_eq!(query_param(url, "code").as_deref(), Some("4/0AQ"));
        assert_eq!(query_param(url, "state").as_deref(), Some("abc"));
        assert_eq!(query_param(url, "error"), None);
    }
}
