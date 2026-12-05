//! The human says yes, not the agent: a window on the Mac (Touch ID or the password)
//! before a change that reaches someone else or is hard to take back.
//!
//! `--yes` alone was enough when a person typed it. An agent types it too, so for the
//! actions listed in `[approve] window` (default: trash and unsubscribe; archive is
//! undone by `solomail undo`) solomail opens the approval window first, if one is
//! installed: `SOLOMAIL_APPROVE` (a path; `off` disables), else `~/.solo/bin/approve`
//! (solo-factory `tools/approve`). Without a window tool, `--yes` works as before.
//!
//! ```toml
//! [approve]
//! window = ["trash", "unsubscribe"]   # [] = never ask; add "archive" to ask for it too
//! ```

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use anyhow::{Context, Result};

use crate::paths::home;

/// The window tool to run, or None when there is none (or it is switched off).
pub fn tool() -> Option<PathBuf> {
    match std::env::var("SOLOMAIL_APPROVE") {
        Ok(v) if v == "off" => None,
        Ok(v) if !v.is_empty() => Some(crate::paths::expand(&v)).filter(|p| p.exists()),
        _ => Some(home().join(".solo/bin/approve")).filter(|p| p.exists()),
    }
}

/// Whether `action` (trash, unsubscribe, archive) asks in the window.
pub fn wanted(action: &str) -> bool {
    wanted_in(
        std::fs::read_to_string(crate::config_path())
            .ok()
            .as_deref(),
        action,
    )
}

/// `wanted` for the accounts file's text (None: no file).
pub fn wanted_in(config: Option<&str>, action: &str) -> bool {
    let listed = config
        .and_then(|raw| toml::from_str::<toml::Value>(raw).ok())
        .and_then(|v| v.get("approve")?.get("window")?.as_array().cloned());
    match listed {
        Some(a) => a.iter().any(|x| x.as_str() == Some(action)),
        None => matches!(action, "trash" | "unsubscribe"),
    }
}

/// True when the action may go ahead: not one that asks, no window installed, or the
/// person approved in it. `body` is what they read before deciding.
pub fn confirm(action: &str, title: &str, body: &str) -> Result<bool> {
    if !wanted(action) {
        return Ok(true);
    }
    let kind = if action == "trash" { "delete" } else { action };
    match tool() {
        Some(tool) => ask(&tool, title, body, kind),
        None => Ok(true),
    }
}

/// Run the window tool; approved only on exit 0 with `"approved": true`.
pub fn ask(tool: &std::path::Path, title: &str, body: &str, kind: &str) -> Result<bool> {
    let mut child = Command::new(tool)
        .args([
            "--title", title, "--action", "Yes", "--cancel", "No", "--kind", kind,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("starting {}", tool.display()))?;
    child
        .stdin
        .take()
        .context("approve stdin")?
        .write_all(body.as_bytes())?;
    let out = child.wait_with_output()?;
    let said = String::from_utf8_lossy(&out.stdout);
    Ok(out.status.success() && said.contains("\"approved\": true"))
}
