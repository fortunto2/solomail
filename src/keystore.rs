//! Where tokens and keys live: the OS keystore, never a config file. The same
//! conventions as `solo secret` (solo-factory's secrets skill), so the two see
//! the same items:
//!
//! - macOS: the Keychain, through `security` (a generic password, service +
//!   account); written through `security -i` on stdin, never argv.
//! - Linux: libsecret, through `secret-tool` (attributes `service`, `account`).
//! - Anywhere else, or by choice: `SECRETS_BACKEND=file` with
//!   `SECRETS_FILE_STORE=<dir>`, one file `<service>@<account>`, mode 0600.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Backend {
    Keychain,
    SecretTool,
    File(PathBuf),
}

fn on_path(tool: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(tool).is_file()))
}

/// The keystore this machine offers, picked as `solo secret` picks it.
pub fn backend() -> Result<Backend> {
    if std::env::var("SECRETS_BACKEND").as_deref() == Ok("file") {
        let dir = std::env::var("SECRETS_FILE_STORE")
            .context("SECRETS_BACKEND=file needs SECRETS_FILE_STORE=<dir>")?;
        return Ok(Backend::File(crate::paths::expand(&dir)));
    }
    if on_path("security") {
        Ok(Backend::Keychain)
    } else if on_path("secret-tool") {
        Ok(Backend::SecretTool)
    } else {
        bail!(
            "no keystore: needs macOS `security` or Linux `secret-tool` (libsecret-tools), \
             or SECRETS_BACKEND=file with SECRETS_FILE_STORE=<dir>"
        )
    }
}

fn trimmed(v: String) -> Option<String> {
    Some(v.trim().to_string()).filter(|v| !v.is_empty())
}

impl Backend {
    pub fn name(&self) -> &'static str {
        match self {
            Backend::Keychain => "macOS Keychain",
            Backend::SecretTool => "libsecret",
            Backend::File(_) => "file store",
        }
    }

    /// The value, None when there is none. `account` None: any account.
    pub fn get(&self, service: &str, account: Option<&str>) -> Result<Option<String>> {
        let out = match self {
            Backend::File(dir) => {
                let path = match account {
                    Some(a) => Some(dir.join(format!("{service}@{a}"))),
                    None => std::fs::read_dir(dir)
                        .into_iter()
                        .flatten()
                        .flatten()
                        .find(|e| {
                            e.file_name()
                                .to_string_lossy()
                                .starts_with(&format!("{service}@"))
                        })
                        .map(|e| e.path()),
                };
                return Ok(path
                    .and_then(|p| std::fs::read_to_string(p).ok())
                    .and_then(trimmed));
            }
            Backend::Keychain => {
                let mut c = Command::new("security");
                c.args(["find-generic-password", "-s", service, "-w"]);
                if let Some(a) = account {
                    c.args(["-a", a]);
                }
                c.stderr(Stdio::null())
                    .output()
                    .context("running security(1)")?
            }
            Backend::SecretTool => {
                let mut c = Command::new("secret-tool");
                c.args(["lookup", "service", service]);
                if let Some(a) = account {
                    c.args(["account", a]);
                }
                c.stderr(Stdio::null())
                    .output()
                    .context("running secret-tool")?
            }
        };
        if !out.status.success() {
            return Ok(None);
        }
        Ok(trimmed(String::from_utf8_lossy(&out.stdout).into_owned()))
    }

    /// Store a value, replacing any. It goes on stdin (or into a 0600 file),
    /// never on a command line, where a process list would show it.
    pub fn set(&self, service: &str, account: &str, label: &str, value: &str) -> Result<()> {
        let safe = |s: &str| {
            !s.is_empty()
                && !s.contains("..")
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_./~+=@".contains(c))
        };
        let label_ok = label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " -_.".contains(c));
        if !safe(value) || !safe(account) || !safe(service) || !label_ok {
            bail!("refusing to store a value or a name with unexpected characters");
        }
        match self {
            Backend::File(dir) => {
                use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
                std::fs::create_dir_all(dir)?;
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
                let mut f = std::fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(dir.join(format!("{service}@{account}")))?;
                f.write_all(value.as_bytes())?;
                Ok(())
            }
            Backend::Keychain => {
                let mut child = Command::new("security")
                    .arg("-i")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .spawn()
                    .context("running security(1)")?;
                writeln!(
                    child.stdin.take().expect("piped"),
                    "add-generic-password -U -s {service} -a {account} -l \"{label}\" -w \"{value}\""
                )?;
                let out = child.wait_with_output()?;
                let err = String::from_utf8_lossy(&out.stderr);
                if !out.status.success() || err.contains("rror") {
                    bail!("Keychain write failed: {}", err.trim());
                }
                Ok(())
            }
            Backend::SecretTool => {
                let mut child = Command::new("secret-tool")
                    .args([
                        "store", "--label", label, "service", service, "account", account,
                    ])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .spawn()
                    .context("running secret-tool")?;
                child
                    .stdin
                    .take()
                    .expect("piped")
                    .write_all(value.as_bytes())?;
                let out = child.wait_with_output()?;
                if !out.status.success() {
                    bail!(
                        "secret-tool store failed: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_store_round_trips_privately_and_refuses_odd_names() {
        let d = tempfile::tempdir().unwrap();
        let b = Backend::File(d.path().join("store"));
        assert_eq!(b.get("solomail", Some("work")).unwrap(), None);
        b.set("solomail", "work", "solomail work", "1//refresh-token_x")
            .unwrap();
        assert_eq!(
            b.get("solomail", Some("work")).unwrap().as_deref(),
            Some("1//refresh-token_x")
        );
        assert_eq!(
            b.get("solomail", None).unwrap().as_deref(),
            Some("1//refresh-token_x"),
            "any account"
        );
        b.set("solomail", "work", "solomail work", "newer").unwrap();
        assert_eq!(
            b.get("solomail", Some("work")).unwrap().as_deref(),
            Some("newer")
        );
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(d.path().join("store/solomail@work"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        // A quote would end the Keychain command early; a path would escape the store.
        assert!(b.set("solomail", "work", "l", "v\" -X 00").is_err());
        assert!(b.set("solomail", "../x", "l", "v").is_err());
        assert!(b.set("solomail", "work", "l\"", "v").is_err());
    }
}
