//! Ask the owner to confirm sensitive changes on the Mac with Touch ID or a password.
//!
//! By default, `send`, `trash` and `unsubscribe` with `--yes` open the approval
//! window if installed. Drafts never ask. Set `SOLOMAIL_APPROVE` to a tool path
//! or `off` to disable it. The default tool is `~/.solo/bin/approve` (solo-factory
//! `tools/approve`). Where it was never installed, `--yes` goes ahead with a warning; a
//! tool or a window list that is configured without the tool being there is an error.
//! One window shows at a time, across every solomail on the machine.
//!
//! ```toml
//! [approve]
//! window = ["trash", "unsubscribe", "send"]   # [] disables the window
//! ```

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};

use crate::paths::home;

/// The window tool to run, or None when it is switched off or was never set up (then a
/// line on stderr says so). A tool that was asked for, by `SOLOMAIL_APPROVE` or by
/// `asked` (the config lists the action), and is not there is an error: the owner
/// believes a window guards the change.
pub fn tool(asked: bool) -> Result<Option<PathBuf>> {
    tool_in(
        std::env::var("SOLOMAIL_APPROVE").ok().as_deref(),
        home().join(".solo/bin/approve"),
        asked,
    )
}

fn tool_in(set: Option<&str>, default: PathBuf, asked: bool) -> Result<Option<PathBuf>> {
    let (path, asked) = match set {
        Some("off") => return Ok(None),
        Some(v) if !v.is_empty() => (crate::paths::expand(v), true),
        _ => (default, asked),
    };
    if path.is_file() {
        return Ok(Some(path));
    }
    ensure!(
        !asked,
        "the approval tool {} is missing: install it, or set SOLOMAIL_APPROVE=off to work without a window",
        path.display()
    );
    note(&format!(
        "Warning: no approval tool at {}, so --yes goes ahead without a window (SOLOMAIL_APPROVE=off silences this)",
        path.display()
    ));
    Ok(None)
}

/// `[approve] window` in the accounts file's text; None when it is not set.
fn listed(config: Option<&str>) -> Option<Vec<toml::Value>> {
    toml::from_str::<toml::Value>(config?)
        .ok()?
        .get("approve")?
        .get("window")?
        .as_array()
        .cloned()
}

fn config() -> Option<String> {
    std::fs::read_to_string(crate::config_path()).ok()
}

/// Whether `action` (trash, unsubscribe, send, archive) asks in the window, by the
/// accounts file's text (None: no file).
pub fn wanted_in(config: Option<&str>, action: &str) -> bool {
    match listed(config) {
        Some(a) => a.iter().any(|x| x.as_str() == Some(action)),
        None => matches!(action, "trash" | "unsubscribe" | "send"),
    }
}

/// What came back from the window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Approved,
    Refused,
    /// The window closed by itself: nobody answered.
    TimedOut,
    /// No answer from a person: the window did not open or broke off, and why.
    NotShown(String),
}

/// The answer and what the owner typed in the window's comment field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub answer: Answer,
    pub comment: String,
    /// The text as the owner changed it in the window; None when it stayed as it was.
    pub text: Option<String>,
}

/// What the window shows: the title, facts as (key, value) and the text itself. A key that starts
/// with `!` stands out, the first of them as the headline; one with `^` stands above the text.
#[derive(Debug, Default)]
pub struct Page {
    pub title: String,
    pub facts: Vec<(String, String)>,
    pub body: String,
    /// The owner may change the text, and `Reply::text` is what goes.
    pub editable: bool,
}

impl From<Answer> for Reply {
    fn from(answer: Answer) -> Self {
        Self {
            answer,
            comment: String::new(),
            text: None,
        }
    }
}

impl Reply {
    /// Why the change does not go ahead; None when it was approved.
    pub fn refusal(&self) -> Option<String> {
        let mut said = match &self.answer {
            Answer::Approved => return None,
            Answer::Refused => "the owner declined it in the approval window".to_string(),
            Answer::TimedOut => {
                format!("nobody answered the approval window in {WAIT_SECS} s; it was not declined")
            }
            Answer::NotShown(why) => format!("the approval window gave no answer: {why}"),
        };
        if !self.comment.is_empty() {
            said.push_str(&format!(". The owner's comment: {}", self.comment));
        }
        Some(said)
    }
}

/// `decide` as a yes or no. A window nobody answered is an error, not a no.
pub fn confirm(action: &str, title: &str, body: &str) -> Result<bool> {
    let reply = decide(action, &Page::text(title, body))?;
    match reply.answer {
        Answer::Approved => Ok(true),
        Answer::Refused => Ok(false),
        _ => bail!("Not done: {}", reply.refusal().unwrap_or_default()),
    }
}

impl Page {
    /// A page of text alone.
    pub fn text(title: &str, body: &str) -> Self {
        Self {
            title: title.into(),
            body: body.into(),
            ..Self::default()
        }
    }
}

/// Ask in the window, one window at a time. Approved without asking when the action is not
/// one that asks, or there is no window.
pub fn decide(action: &str, page: &Page) -> Result<Reply> {
    let config = config();
    if !wanted_in(config.as_deref(), action) {
        return Ok(Answer::Approved.into());
    }
    let Some(tool) = tool(listed(config.as_deref()).is_some())? else {
        return Ok(Answer::Approved.into());
    };
    let kind = if action == "trash" { "delete" } else { action };
    let lock = crate::db_path().with_file_name("approve.lock");
    let reply = in_turn(&lock, &tool, page, kind)?;
    if reply.answer == Answer::Approved && !reply.comment.is_empty() {
        note(&format!(
            "Approved with the owner's comment: {}",
            reply.comment
        ));
    }
    Ok(reply)
}

/// Seconds the window stays open, the most it may while its text is being changed (the tool's own
/// limit), then the time left for its Touch ID step to end.
const WAIT_SECS: u64 = 180;
const EDIT_SECS: u64 = 900;
const GRACE_SECS: u64 = 60;

/// Wait for this process's turn at `path`, saying `waiting` when another holds it. The turn
/// lasts while any copy of the file is open.
pub(crate) fn turn(path: &Path, waiting: &str) -> Result<File> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut make = File::options();
    make.create(true).append(true);
    make.open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    // Read-only, so what the window tool prints on this handle goes nowhere.
    let turn = File::open(path)?;
    match turn.try_lock() {
        Ok(()) => return Ok(turn),
        Err(std::fs::TryLockError::WouldBlock) => {}
        Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
    }
    note(waiting);
    turn.lock()?;
    Ok(turn)
}

/// Show the window once no other one is open.
fn in_turn(lock: &Path, tool: &Path, page: &Page, kind: &str) -> Result<Reply> {
    let turn = turn(
        lock,
        "Queued behind another approval window, nothing done yet",
    )?;
    note(&format!(
        "Waiting for approval, up to {WAIT_SECS} s, nothing done yet: {}",
        page.title
    ));
    let open = if page.editable { EDIT_SECS } else { WAIT_SECS };
    let limit = Duration::from_secs(open + GRACE_SECS);
    show(tool, page, kind, Some(turn), limit)
}

/// Run the window tool; approved only on exit 0 with `"approved": true`.
pub fn ask(tool: &Path, title: &str, body: &str, kind: &str) -> Result<bool> {
    let limit = Duration::from_secs(WAIT_SECS + GRACE_SECS);
    let page = Page::text(title, body);
    Ok(show(tool, &page, kind, None, limit)?.answer == Answer::Approved)
}

fn show(
    tool: &Path,
    page: &Page,
    kind: &str,
    turn: Option<File>,
    limit: Duration,
) -> Result<Reply> {
    // What the letter says and to whom goes through stdin: arguments are open to every process.
    let asked = json!({"title": page.title, "body": page.body, "meta": page.facts,
        "action": "Yes", "timeout": WAIT_SECS});
    let mut child = Command::new(tool)
        .args(["--json", "--cancel", "No", "--kind", kind])
        .args(page.editable.then_some("--editable"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        // The window holds the queue's lock through this handle, so when solomail is killed
        // the next window still waits until this one has closed.
        .stderr(turn.map_or_else(Stdio::null, Stdio::from))
        .spawn()
        .with_context(|| format!("starting {}", tool.display()))?;
    let mut stdin = child.stdin.take().context("approve stdin")?;
    let mut stdout = child.stdout.take().context("approve stdout")?;
    // Each on its own thread: a tool that never reads must not hold this one past `limit`, and a
    // long text coming back must not hold the tool.
    let read = std::thread::spawn(move || stdin.write_all(asked.to_string().as_bytes()).is_ok());
    let said = std::thread::spawn(move || {
        let mut said = Vec::new();
        stdout.read_to_end(&mut said).map(|_| said)
    });
    let end = Instant::now() + limit;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= end {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(Answer::NotShown(format!("no answer in {} s", limit.as_secs())).into());
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let said = said.join().ok().and_then(Result::ok).unwrap_or_default();
    let read = read.join().unwrap_or(false);
    let mut reply = reply(status.success(), &String::from_utf8_lossy(&said), read);
    let kept = |text: &String| page.editable && *text != page.body;
    reply.text = reply.text.filter(kept);
    Ok(reply)
}

/// The tool's JSON line, its exit status and whether it took the whole text.
fn reply(success: bool, stdout: &str, read: bool) -> Reply {
    let Some(v) = stdout
        .lines()
        .rev()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["approved"].is_boolean())
    else {
        return Answer::NotShown("the tool ended without a word".into()).into();
    };
    let how = v["how"].as_str().unwrap_or("");
    let answer = match (v["approved"] == true, how) {
        (true, _) if !(v["text"].is_null() || v["text"].is_string()) => {
            Answer::NotShown("it gave the changed text back in a way that cannot be read".into())
        }
        (true, _) if success && read => Answer::Approved,
        (true, _) if !read => Answer::NotShown("it did not show the whole text".into()),
        (true, _) => Answer::NotShown("the tool said yes and failed".into()),
        (false, "timeout") => Answer::TimedOut,
        (false, "refused" | "") => Answer::Refused,
        (false, "auth-failed") => {
            Answer::NotShown("Touch ID or the password failed or was cancelled".into())
        }
        (false, other) => Answer::NotShown(other.into()),
    };
    Reply {
        answer,
        comment: v["comment"].as_str().unwrap_or("").trim().to_string(),
        text: v["text"].as_str().map(String::from),
    }
}

/// One line on stderr. A closed stderr must not stop a change half-way, as `eprintln!` would.
pub(crate) fn note(line: &str) {
    let _ = writeln!(std::io::stderr().lock(), "{line}");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A window tool that reads the text and then runs `script`.
    fn fake(dir: &Path, script: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join("approve");
        std::fs::write(&p, format!("#!/bin/sh\ncat > /dev/null\n{script}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    fn shown(script: &str, limit: Duration) -> Reply {
        let d = tempfile::tempdir().unwrap();
        show(
            &fake(d.path(), script),
            &Page::text("t", "b"),
            "send",
            None,
            limit,
        )
        .unwrap()
    }

    #[test]
    fn a_window_nobody_answered_is_not_a_refusal() {
        let long = Duration::from_secs(60);
        let r = shown(
            r#"echo '{"approved": false, "how": "timeout", "scope": null, "comment": ""}'; exit 1"#,
            long,
        );
        assert_eq!(r.answer, Answer::TimedOut);
        assert!(r.refusal().unwrap().contains("nobody answered"));
        let r = shown(
            r#"echo '{"approved": false, "how": "refused", "comment": "wrong Jane"}'; exit 1"#,
            long,
        );
        assert_eq!(r.answer, Answer::Refused);
        assert!(r.refusal().unwrap().contains("wrong Jane"));
        for broken in [
            "exit 1",
            r#"echo '{"approved": false, "how": "auth-failed"}'; exit 2"#,
            r#"echo '{"approved": true, "how": "button"}'; exit 1"#,
            r#"echo '{"approved": true, "how": "button", "text": ["Pay $100"]}'"#,
        ] {
            let r = shown(broken, long);
            assert!(matches!(r.answer, Answer::NotShown(_)), "{broken}: {r:?}");
        }
        let yes = r#"echo '{"approved": true, "how": "touch-id"}'"#;
        assert_eq!(shown(yes, long).refusal(), None);
        // A tool that hangs is stopped.
        let r = shown("exec sleep 30", Duration::from_millis(300));
        assert!(matches!(r.answer, Answer::NotShown(_)), "{r:?}");
    }

    #[test]
    fn the_window_gets_the_facts_and_gives_the_changed_text_back() {
        let d = tempfile::tempdir().unwrap();
        let tool = d.path().join("approve");
        let (args, asked) = (d.path().join("args"), d.path().join("asked"));
        let said = r#"{"approved": true, "how": "touch-id", "text": "Hi, Jane"}"#;
        fake(
            d.path(),
            &format!("printf '%s\\n' \"$@\" > {}\necho '{said}'", args.display()),
        );
        let script = std::fs::read_to_string(&tool).unwrap();
        let script = script.replace("/dev/null", asked.to_str().unwrap());
        std::fs::write(&tool, script).unwrap();
        let mut page = Page::text("t", "Hi");
        page.facts = vec![("!To".into(), "a=b@x.org".into())];
        let text = |page: &Page| {
            let limit = Duration::from_secs(60);
            show(&tool, page, "send", None, limit).unwrap().text
        };
        assert_eq!(text(&page), None, "a text nobody was asked to change");
        page.editable = true;
        assert_eq!(text(&page).unwrap(), "Hi, Jane");
        let args = std::fs::read_to_string(args).unwrap();
        assert!(args.contains("--editable\n"), "{args}");
        assert!(!args.contains("x.org"), "every process can read it: {args}");
        let asked: Value = serde_json::from_slice(&std::fs::read(asked).unwrap()).unwrap();
        assert_eq!(asked["meta"], json!([["!To", "a=b@x.org"]]));
        assert_eq!(
            (&asked["title"], &asked["body"]),
            (&json!("t"), &json!("Hi"))
        );
    }

    #[test]
    fn a_long_text_comes_back_whole() {
        let d = tempfile::tempdir().unwrap();
        let long = "a".repeat(1 << 20);
        let answer = d.path().join("answer");
        let said = json!({"approved": true, "how": "button", "text": long}).to_string();
        std::fs::write(&answer, said).unwrap();
        let tool = fake(d.path(), &format!("cat {}", answer.display()));
        let mut page = Page::text("t", "Hi");
        page.editable = true;
        let limit = Duration::from_secs(20);
        let r = show(&tool, &page, "send", None, limit).unwrap();
        assert_eq!(r.text.map(|t| t.len()), Some(long.len()), "{:?}", r.answer);
    }

    #[test]
    fn a_configured_tool_that_is_missing_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let (gone, there) = (d.path().join("gone"), fake(d.path(), ""));
        let set = gone.to_str().unwrap();
        assert!(tool_in(Some(set), there.clone(), false).is_err());
        assert!(tool_in(None, gone.clone(), true).is_err());
        // Never set up: it goes on without a window, and says so.
        assert_eq!(tool_in(None, gone.clone(), false).unwrap(), None);
        assert_eq!(tool_in(Some("off"), there.clone(), true).unwrap(), None);
        assert_eq!(tool_in(Some(""), there.clone(), true).unwrap(), Some(there));
    }

    #[test]
    fn two_windows_are_never_open_at_once() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().display();
        let tool = fake(
            d.path(),
            &format!(
                "mkdir {dir}/open || touch {dir}/overlap\nsleep 0.3\nrmdir {dir}/open\n\
                 echo '{{\"approved\": true, \"how\": \"button\"}}'"
            ),
        );
        let lock = d.path().join("approve.lock");
        std::thread::scope(|s| {
            for _ in 0..3 {
                s.spawn(|| {
                    let r = in_turn(&lock, &tool, &Page::text("t", "b"), "send").unwrap();
                    assert_eq!(r.answer, Answer::Approved);
                });
            }
        });
        assert!(!d.path().join("overlap").exists());
    }

    /// When solomail is killed its window stays: the queue has to wait for the window.
    #[test]
    fn the_window_itself_holds_the_queue() {
        let d = tempfile::tempdir().unwrap();
        let tool = fake(d.path(), "sleep 2 < /dev/null > /dev/null &");
        let lock = d.path().join("approve.lock");
        in_turn(&lock, &tool, &Page::text("t", "b"), "send").unwrap();
        let next = File::open(&lock).unwrap();
        assert!(next.try_lock().is_err(), "the tool's copy is still open");
    }
}
