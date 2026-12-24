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
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Backend {
    Keychain,
    SecretTool,
    File(PathBuf),
}

/// The keystore this machine offers, picked as `solo secret` picks it.
pub fn backend() -> Result<Backend> {
    if std::env::var("SECRETS_BACKEND").as_deref() == Ok("file") {
        let dir = std::env::var("SECRETS_FILE_STORE")
            .context("SECRETS_BACKEND=file needs SECRETS_FILE_STORE=<dir>")?;
        return Ok(Backend::File(crate::paths::expand(&dir)));
    }
    if crate::paths::on_path("security") {
        Ok(Backend::Keychain)
    } else if crate::paths::on_path("secret-tool") {
        Ok(Backend::SecretTool)
    } else {
        bail!(
            "no keystore: needs macOS `security` or Linux `secret-tool` (libsecret-tools), \
             or SECRETS_BACKEND=file with SECRETS_FILE_STORE=<dir>"
        )
    }
}

/// Long enough to type a password into the keystore's unlock prompt.
const UNLOCK: Duration = Duration::from_secs(120);

/// Run a keystore lookup, at most `limit`: a locked keystore puts up a prompt and waits.
fn run(mut c: Command, limit: Duration) -> Result<Output> {
    let tool = c.get_program().to_string_lossy().into_owned();
    let mut child = c
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("running {tool}"))?;
    let start = Instant::now();
    let mut told = false;
    while child.try_wait()?.is_none() {
        let waited = start.elapsed();
        if waited >= limit {
            let _ = child.kill();
            let _ = child.wait();
            bail!(
                "the keystore did not answer in {} s ({tool}): unlock it and run this again",
                limit.as_secs()
            );
        }
        if !told && waited >= Duration::from_secs(2) {
            told = true;
            crate::approve::note("Waiting for the keystore: it may be asking to be unlocked");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(child.wait_with_output()?)
}

/// The value a lookup printed, None when `missing` says there is none. Any other failure
/// (locked, refused, broken) is an error: it does not mean there is no token.
fn found(tool: &str, out: &Output, missing: impl Fn(&Output) -> bool) -> Result<Option<String>> {
    if out.status.success() {
        return Ok(trimmed(String::from_utf8_lossy(&out.stdout).into_owned()));
    }
    if missing(out) {
        return Ok(None);
    }
    let said = String::from_utf8_lossy(&out.stderr);
    bail!(
        "the keystore could not be read ({tool}, {}): {}",
        out.status,
        said.trim()
    )
}

/// None when there is no such file; any other failure is an error.
fn present<T>(r: std::io::Result<T>) -> Result<Option<T>> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).context("reading the file store"),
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

    /// The value, None when there is none. `account` None: any account. A keystore that
    /// cannot be read is an error.
    pub fn get(&self, service: &str, account: Option<&str>) -> Result<Option<String>> {
        match self {
            Backend::File(dir) => {
                let path = match account {
                    Some(a) => Some(dir.join(format!("{service}@{a}"))),
                    None => present(std::fs::read_dir(dir))?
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
                let Some(path) = path else { return Ok(None) };
                Ok(present(std::fs::read_to_string(path))?.and_then(trimmed))
            }
            Backend::Keychain => {
                let mut c = Command::new("security");
                c.args(["find-generic-password", "-s", service, "-w"]);
                if let Some(a) = account {
                    c.args(["-a", a]);
                }
                // 44: errSecItemNotFound, the only "there is none".
                found("security", &run(c, UNLOCK)?, |o| {
                    o.status.code() == Some(44)
                })
            }
            Backend::SecretTool => {
                let mut c = Command::new("secret-tool");
                c.args(["lookup", "service", service]);
                if let Some(a) = account {
                    c.args(["account", a]);
                }
                // It exits 1 either way, and says why only when something is wrong.
                found("secret-tool", &run(c, UNLOCK)?, |o| {
                    o.stderr.trim_ascii().is_empty()
                })
            }
        }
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
    fn only_a_missing_item_reads_as_no_token() {
        let sh = |script: &str| {
            let mut c = Command::new("/bin/sh");
            c.args(["-c", script]);
            run(c, UNLOCK).unwrap()
        };
        let keychain = |o: &Output| found("security", o, |o| o.status.code() == Some(44));
        assert_eq!(
            keychain(&sh("echo token")).unwrap().as_deref(),
            Some("token")
        );
        assert_eq!(keychain(&sh("exit 44")).unwrap(), None);
        let locked = keychain(&sh("echo 'interaction not allowed' >&2; exit 36")).unwrap_err();
        assert!(locked.to_string().contains("interaction not allowed"));
    }

    #[test]
    fn a_keystore_that_never_answers_ends_at_the_limit() {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", "exec sleep 30"]);
        let start = Instant::now();
        let e = run(c, Duration::from_millis(200)).unwrap_err();
        assert!(e.to_string().contains("did not answer"), "{e}");
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn the_file_store_round_trips_privately_and_refuses_odd_names() {
        let d = tempfile::tempdir().unwrap();
        let b = Backend::File(d.path().join("store"));
        assert_eq!(b.get("solomail", Some("work")).unwrap(), None);
        assert_eq!(b.get("solomail", None).unwrap(), None);
        // A folder where the file should be: there, and not readable.
        std::fs::create_dir_all(d.path().join("store/solomail@odd")).unwrap();
        assert!(b.get("solomail", Some("odd")).is_err());
        std::fs::remove_dir(d.path().join("store/solomail@odd")).unwrap();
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
