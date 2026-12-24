//! Attachments: list them, fetch one through the Gmail API, keep the original on disk and
//! shrink what reaches the agent's context. A raw 1440x780 screenshot as base64 text costs tens
//! of thousands of tokens; a 1200 px image block costs about 1.5k. So the original is saved
//! untouched, an image gets a sibling preview (long side at most 1200 px), a PDF gets its text
//! (`pdftotext`) and, for pages without a text layer, a rendered page preview (`pdftoppm` or
//! `mutool`). Missing tools are skipped, never fatal. Nothing here puts the original's bytes
//! into a text result.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use base64::Engine;
use serde_json::{Value, json};

use crate::google::Google;
use crate::paths::home;

/// Longest side of a preview, in pixels.
pub const PREVIEW_PX: u32 = 1200;
/// PDF text returned in a result unless `full`, in characters.
pub const TEXT_CAP: usize = 4000;
/// A PDF page with less text than this (characters) counts as a scan.
const SCAN_BELOW: usize = 30;
/// Scanned pages rendered to a preview at most.
const MAX_PAGE_PREVIEWS: usize = 3;
const JPEG_QUALITY: u8 = 80;

#[derive(Debug, Clone, PartialEq)]
pub struct Att {
    pub index: usize,
    pub filename: String,
    pub mime: String,
    pub size: u64,
    pub attachment_id: Option<String>,
    /// Small parts Gmail inlines in the message body instead of a separate fetch.
    pub inline: Option<String>,
}

/// Every attachment of a `messages.get?format=full` payload, in order, numbered from 1.
pub fn list(message: &Value) -> Vec<Att> {
    let mut out = Vec::new();
    walk(&message["payload"], &mut out);
    out
}

fn walk(part: &Value, out: &mut Vec<Att>) {
    if let Some(parts) = part["parts"].as_array() {
        for p in parts {
            walk(p, out);
        }
        return;
    }
    let id = part["body"]["attachmentId"].as_str();
    let name = part["filename"].as_str().filter(|f| !f.is_empty());
    if name.is_none() && id.is_none() {
        return;
    }
    let mime = part["mimeType"].as_str().unwrap_or("").to_string();
    let index = out.len() + 1;
    let filename = name.map(str::to_string).unwrap_or_else(|| {
        format!(
            "attachment-{index}.{}",
            mime.rsplit('/').next().unwrap_or("bin")
        )
    });
    out.push(Att {
        index,
        filename,
        mime,
        size: part["body"]["size"].as_u64().unwrap_or(0),
        attachment_id: id.map(str::to_string),
        inline: id
            .is_none()
            .then(|| part["body"]["data"].as_str().map(str::to_string))
            .flatten(),
    });
}

fn listing(account: &str, message_id: &str, atts: &[Att]) -> Value {
    json!({
        "account": account,
        "message_id": message_id,
        "attachments": atts.iter().map(|a| json!({
            "index": a.index, "filename": a.filename, "mime": a.mime, "size": a.size,
        })).collect::<Vec<_>>(),
    })
}

/// The one attachment `--index` (from 1) or `--name` selects.
pub fn select<'a>(atts: &'a [Att], index: Option<usize>, name: Option<&str>) -> Result<&'a Att> {
    match (index, name) {
        (Some(i), _) => atts
            .iter()
            .find(|a| a.index == i)
            .with_context(|| format!("no attachment {i}; the message has {}", atts.len())),
        (None, Some(n)) => {
            let n = n.to_lowercase();
            let exact: Vec<_> = atts
                .iter()
                .filter(|a| a.filename.to_lowercase() == n)
                .collect();
            let found = if exact.is_empty() {
                atts.iter()
                    .filter(|a| a.filename.to_lowercase().contains(&n))
                    .collect()
            } else {
                exact
            };
            match found.as_slice() {
                [one] => Ok(one),
                [] => bail!("no attachment named {n}"),
                many => bail!(
                    "{} attachments match {n}: use --index ({})",
                    many.len(),
                    many.iter()
                        .map(|a| a.index.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            }
        }
        (None, None) => bail!("give an index or a name"),
    }
}

/// A file name that cannot leave the target directory.
fn safe_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("");
    let clean: String = base
        .chars()
        .map(|c| if c.is_control() { '_' } else { c })
        .collect();
    let clean = clean.trim().trim_start_matches('.');
    if clean.is_empty() {
        "attachment".into()
    } else {
        clean.to_string()
    }
}

/// Save `bytes` as `dir/name`. The same bytes already there are reused; different bytes under
/// the same name go to `name (1).ext`, never over the old file.
pub fn save_original(dir: &Path, name: &str, bytes: &[u8]) -> Result<PathBuf> {
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let name = safe_name(name);
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s.to_string(), format!(".{e}")),
        _ => (name.clone(), String::new()),
    };
    for n in 0.. {
        let file = if n == 0 {
            name.clone()
        } else {
            format!("{stem} ({n}){ext}")
        };
        let path = dir.join(file);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut f) => {
                std::io::Write::write_all(&mut f, bytes)?;
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if std::fs::read(&path).is_ok_and(|old| old == bytes) {
                    return Ok(path);
                }
            }
            Err(e) => return Err(e).with_context(|| format!("write {}", path.display())),
        }
    }
    unreachable!()
}

/// Fetched attachments are a cache: kept this long after their folder was last written, then
/// removed by the next fetch. An original that matters is copied out with `--out`.
pub const KEEP_DAYS: u64 = 14;
/// Written into each cache folder solomail makes: only a folder holding it is ever swept, so
/// `SOLOMAIL_ATTACHMENTS` may point at a folder with other things in it.
const MARKER: &str = ".solomail-cache";

/// The cache root: `SOLOMAIL_ATTACHMENTS`, else the OS cache folder (`~/Library/Caches` on
/// macOS, `$XDG_CACHE_HOME` or `~/.cache` elsewhere) + `solomail/attachments`.
pub fn cache_root() -> PathBuf {
    if let Some(p) = std::env::var_os("SOLOMAIL_ATTACHMENTS").filter(|p| !p.is_empty()) {
        return PathBuf::from(p);
    }
    os_cache()
}

/// The cache folder when none is configured: nobody else writes there.
fn os_cache() -> PathBuf {
    let base = if cfg!(target_os = "macos") {
        home().join("Library").join("Caches")
    } else {
        std::env::var_os("XDG_CACHE_HOME")
            .filter(|p| !p.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home().join(".cache"))
    };
    base.join("solomail").join("attachments")
}

/// `<cache_root>/<account>/<message_id>`
pub fn default_dir(account: &str, message_id: &str) -> PathBuf {
    cache_root()
        .join(safe_name(account))
        .join(safe_name(message_id))
}

/// Make a cache folder for one message, marked as solomail's own. A folder that was already
/// there without the mark stays unmarked: it may be someone else's.
fn make_cache_dir(dir: &Path) -> Result<()> {
    if let Some(up) = dir.parent() {
        std::fs::create_dir_all(up).with_context(|| format!("create {}", up.display()))?;
    }
    match std::fs::create_dir(dir) {
        Ok(()) => Ok(std::fs::write(dir.join(MARKER), b"")?),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e).with_context(|| format!("create {}", dir.display())),
    }
}

/// Remove message folders under `root/<account>/` last written before `cutoff` that solomail
/// made (marked, or in its own OS cache, where older versions left no mark); returns how many
/// went. A link is never followed: what it points at is outside the cache. Errors are skipped: a cache sweep must never fail the fetch it runs before.
pub fn prune(root: &Path, cutoff: std::time::SystemTime) -> usize {
    let mut gone = 0;
    let own_root = root == os_cache();
    let Ok(accounts) = std::fs::read_dir(root) else {
        return 0;
    };
    let is_dir = |e: &std::fs::DirEntry| e.file_type().is_ok_and(|t| t.is_dir());
    for acct in accounts.flatten().filter(is_dir) {
        let Ok(msgs) = std::fs::read_dir(acct.path()) else {
            continue;
        };
        for m in msgs.flatten().filter(is_dir) {
            let old = m
                .metadata()
                .and_then(|md| md.modified())
                .map(|t| t < cutoff)
                .unwrap_or(false);
            let ours = own_root || m.path().join(MARKER).is_file();
            if old && ours && std::fs::remove_dir_all(m.path()).is_ok() {
                gone += 1;
            }
        }
    }
    gone
}

/// Save what was made from `orig` next to it, as its stem and `suffix`: never over a file that
/// was there before (`save_original`).
fn save_sibling(orig: &Path, suffix: &str, bytes: &[u8]) -> Result<PathBuf> {
    let stem = orig.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let dir = orig.parent().unwrap_or(Path::new("."));
    save_original(dir, &format!("{stem}{suffix}"), bytes)
}

/// The text of a PDF, saved beside it as `<file>.pdf.txt`: `<file>.txt` may be another
/// attachment, or the owner's. A statement or a contract carries card numbers and codes: masked
/// like mail.
fn save_pdf_text(pdf: &Path, pages: &[String]) -> Result<(PathBuf, String)> {
    let all = crate::secrets::redact(&pages.join("\n\n")).into_owned();
    Ok((save_sibling(pdf, ".pdf.txt", all.as_bytes())?, all))
}

/// A preview of an image: aspect kept, never upscaled, long side at most PREVIEW_PX. JPEG
/// stays JPEG (q80); anything else, screenshots above all, becomes PNG so text stays sharp.
/// Returns the bytes, their extension and the size in pixels, or None when the format cannot
/// be decoded.
fn preview_image(bytes: &[u8], jpeg: bool) -> Option<(Vec<u8>, &'static str, u32, u32)> {
    // a small file can declare a huge canvas (a decompression bomb): cap what decoding allocates
    let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .ok()?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    limits.max_alloc = Some(MAX_DECODE_BYTES);
    reader.limits(limits);
    let img = reader.decode().ok()?;
    let img = if img.width().max(img.height()) > PREVIEW_PX {
        img.resize(
            PREVIEW_PX,
            PREVIEW_PX,
            image::imageops::FilterType::Lanczos3,
        )
    } else {
        img
    };
    let mut buf = std::io::Cursor::new(Vec::new());
    let ext = if jpeg {
        let enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut buf, JPEG_QUALITY);
        img.to_rgb8().write_with_encoder(enc).ok()?;
        "jpg"
    } else {
        img.write_to(&mut buf, image::ImageFormat::Png).ok()?;
        "png"
    };
    Some((buf.into_inner(), ext, img.width(), img.height()))
}

/// Decoding caps for an attachment image: 16k pixels a side, 512 MB of pixels.
const MAX_SIDE: u32 = 16_384;
const MAX_DECODE_BYTES: u64 = 512 << 20;
/// A PDF tool gets this long before it is killed.
const TOOL_SECS: u64 = 30;

/// Run a file-parsing tool (poppler, mutool: C/C++ with a history of parser bugs) on an
/// attachment from a stranger: on macOS inside sandbox-exec with no network and writes only
/// under `out_dir` and the temp folders, everywhere with a timeout. Its stdout, or None.
fn run_tool(tool: &str, args: &[&std::ffi::OsStr], out_dir: &Path) -> Option<Vec<u8>> {
    let mut cmd = if cfg!(target_os = "macos") && Path::new("/usr/bin/sandbox-exec").is_file() {
        let dir = out_dir
            .canonicalize()
            .unwrap_or_else(|_| out_dir.to_path_buf());
        let profile = format!(
            "(version 1)(allow default)(deny network*)(deny file-write*)\
             (allow file-write* (subpath \"{}\") (subpath \"/private/var/folders\") \
             (subpath \"/private/tmp\") (literal \"/dev/null\"))",
            dir.display()
        );
        let mut c = Command::new("/usr/bin/sandbox-exec");
        c.arg("-p").arg(profile).arg(tool);
        c
    } else {
        Command::new(tool)
    };
    let mut child = cmd
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut stdout, &mut buf).ok();
        buf
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(TOOL_SECS);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let out = reader.join().ok()?;
                return status.success().then_some(out);
            }
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(50))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

/// Text per page via pdftotext (pages are separated by form feeds), None without the tool.
fn pdf_pages(pdf: &Path) -> Option<Vec<String>> {
    if !crate::paths::on_path("pdftotext") {
        return None;
    }
    let dir = pdf.parent().unwrap_or(Path::new("."));
    let out = run_tool(
        "pdftotext",
        &[
            "-enc".as_ref(),
            "UTF-8".as_ref(),
            pdf.as_os_str(),
            "-".as_ref(),
        ],
        dir,
    )?;
    let text = String::from_utf8_lossy(&out).into_owned();
    let mut pages: Vec<String> = text.split('\x0c').map(str::to_string).collect();
    if pages.len() > 1 && pages.last().is_some_and(|p| p.trim().is_empty()) {
        pages.pop();
    }
    Some(pages)
}

/// Render one page (from 1) to a PNG whose long side is at most PREVIEW_PX. The tool writes
/// into a folder of its own, so it cannot replace a file beside the PDF.
fn render_page(pdf: &Path, page: usize) -> Option<PathBuf> {
    let work = pdf.parent().unwrap_or(Path::new(".")).join(format!(
        ".solomail-render-{}-{page}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt()?
    ));
    std::fs::create_dir(&work).ok()?;
    let bytes = render_in(&work, pdf, page);
    let _ = std::fs::remove_dir_all(&work);
    // mutool sizes by width only; make the cap hold for tall pages too.
    let bytes = bytes?;
    let bytes = preview_image(&bytes, false).map_or(bytes, |(shrunk, ..)| shrunk);
    save_sibling(pdf, &format!(".page{page}.preview.png"), &bytes).ok()
}

fn render_in(work: &Path, pdf: &Path, page: usize) -> Option<Vec<u8>> {
    let target = work.join("page.png");
    let (px, pg) = (PREVIEW_PX.to_string(), page.to_string());
    if crate::paths::on_path("pdftoppm") {
        let prefix = work.join("page");
        run_tool(
            "pdftoppm",
            &[
                "-png".as_ref(),
                "-singlefile".as_ref(),
                "-scale-to".as_ref(),
                px.as_ref(),
                "-f".as_ref(),
                pg.as_ref(),
                "-l".as_ref(),
                pg.as_ref(),
                pdf.as_os_str(),
                prefix.as_os_str(),
            ],
            work,
        )?;
    } else if crate::paths::on_path("mutool") {
        run_tool(
            "mutool",
            &[
                "draw".as_ref(),
                "-o".as_ref(),
                target.as_os_str(),
                "-w".as_ref(),
                px.as_ref(),
                pdf.as_os_str(),
                pg.as_ref(),
            ],
            work,
        )?;
    }
    std::fs::read(&target).ok()
}

fn clip(s: &str, cap: usize) -> (String, bool) {
    if s.chars().count() <= cap {
        return (s.to_string(), false);
    }
    (s.chars().take(cap).collect(), true)
}

/// What reaches the caller for a saved attachment.
pub struct Outcome {
    /// The result as JSON: path, mime, size, preview paths, capped text. No file bytes.
    pub info: Value,
    /// For an image: the bytes and mime of the one image block (the preview, or the original
    /// with `full`).
    pub image: Option<(Vec<u8>, String)>,
}

fn mime_of(att: &Att) -> String {
    let m = att.mime.to_lowercase();
    if !m.is_empty() && m != "application/octet-stream" {
        return m;
    }
    match att
        .filename
        .rsplit('.')
        .next()
        .map(str::to_lowercase)
        .as_deref()
    {
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("pdf") => "application/pdf",
        _ => "application/octet-stream",
    }
    .into()
}

/// Save the original and build its previews. Pure of Gmail: the tests call it with bytes.
pub fn process(att: &Att, bytes: &[u8], dir: &Path, full: bool) -> Result<Outcome> {
    let mime = mime_of(att);
    let path = save_original(dir, &att.filename, bytes)?;
    let mut info = json!({
        "filename": att.filename, "mime": mime, "size": bytes.len(), "path": path,
    });
    let mut image = None;
    if crate::guard::dangerous_file(&att.filename, &mime) {
        info["warning"] =
            json!("this file type runs code or active content; saved, not opened or previewed");
        return Ok(Outcome { info, image });
    }
    if mime.starts_with("image/") {
        let preview = preview_image(bytes, mime == "image/jpeg");
        match &preview {
            Some((b, ext, w, h)) => {
                info["preview_path"] = json!(save_sibling(&path, &format!(".preview.{ext}"), b)?);
                info["preview_size"] = json!([w, h]);
            }
            None => info["note"] = json!("cannot decode this image format; no preview"),
        }
        if full {
            image = Some((bytes.to_vec(), mime.clone()));
        } else if let Some((b, ext, ..)) = preview {
            let out_mime = if ext == "jpg" {
                "image/jpeg"
            } else {
                "image/png"
            };
            image = Some((b, out_mime.into()));
        }
    } else if mime == "application/pdf" {
        match pdf_pages(&path) {
            None => info["note"] = json!("pdftotext not on PATH; text and previews skipped"),
            Some(pages) => {
                let (txt, all) = save_pdf_text(&path, &pages)?;
                let (text, truncated) = if full {
                    (all.clone(), false)
                } else {
                    clip(&all, TEXT_CAP)
                };
                info["pages"] = json!(pages.len());
                info["text_path"] = json!(txt);
                info["text"] = json!(text);
                info["text_chars"] = json!(all.chars().count());
                info["text_truncated"] = json!(truncated);
                let mut flags: Vec<String> = crate::guard::scan(&all)
                    .into_iter()
                    .map(String::from)
                    .collect();
                flags.extend(
                    crate::guard::pdf_active(bytes)
                        .into_iter()
                        .map(|w| format!("PDF has {w}")),
                );
                if !flags.is_empty() {
                    info["suspicious"] = json!(flags);
                }
                let scans: Vec<usize> = pages
                    .iter()
                    .enumerate()
                    .filter(|(_, p)| p.trim().chars().count() < SCAN_BELOW)
                    .map(|(i, _)| i + 1)
                    .take(MAX_PAGE_PREVIEWS)
                    .collect();
                let previews: Vec<Value> = scans
                    .iter()
                    .filter_map(|&n| render_page(&path, n).map(|p| json!({"page": n, "path": p})))
                    .collect();
                if !previews.is_empty() {
                    info["page_previews"] = json!(previews);
                } else if !scans.is_empty() {
                    info["note"] =
                        json!("pages without text found; pdftoppm or mutool needed to render them");
                }
            }
        }
    }
    Ok(Outcome { info, image })
}

/// The account holding `message_id`: the index knows, else the only Gmail account.
fn account_for(message_id: &str, account: Option<&str>) -> Result<crate::Account> {
    if let Some(a) = account {
        return Ok(crate::pick(Some(a))?.remove(0));
    }
    let known: Option<String> = crate::store::Store::open(&crate::db_path())
        .ok()
        .and_then(|s| {
            s.db.query_row(
                "SELECT account FROM messages WHERE id = ?1 LIMIT 1",
                [message_id],
                |r| r.get(0),
            )
            .ok()
        });
    if let Some(name) = known {
        return Ok(crate::pick(Some(&name))?.remove(0));
    }
    let gmail: Vec<_> = crate::pick(None)?
        .into_iter()
        .filter(|a| a.imap.is_none() && a.mailroom.is_none())
        .collect();
    match gmail.as_slice() {
        [one] => Ok(one.clone()),
        _ => bail!("message {message_id} is not in the index: pass --account"),
    }
}

/// The work of `solomail attachment` and the MCP tool mail_attachment.
pub fn run(
    message_id: &str,
    index: Option<usize>,
    name: Option<&str>,
    account: Option<&str>,
    out: Option<&Path>,
    full: bool,
) -> Result<Outcome> {
    let acct = account_for(message_id, account)?;
    let api = Google::connect(&acct)?;
    let message = api.message_full(message_id)?;
    let atts = list(&message);
    if index.is_none() && name.is_none() {
        return Ok(Outcome {
            info: listing(&acct.name, message_id, &atts),
            image: None,
        });
    }
    let att = select(&atts, index, name)?;
    let bytes = match (&att.attachment_id, &att.inline) {
        (Some(id), _) => api.attachment_data(message_id, id)?,
        (None, Some(data)) => decode_b64(data)?,
        (None, None) => bail!("attachment {} has no body", att.filename),
    };
    let dir = match out {
        Some(o) => o.to_path_buf(),
        None => {
            let keep = std::time::Duration::from_secs(KEEP_DAYS * 86_400);
            if let Some(cutoff) = std::time::SystemTime::now().checked_sub(keep) {
                prune(&cache_root(), cutoff);
            }
            let dir = default_dir(&acct.name, message_id);
            make_cache_dir(&dir)?;
            dir
        }
    };
    let mut o = process(att, &bytes, &dir, full)?;
    o.info["account"] = json!(acct.name);
    o.info["message_id"] = json!(message_id);
    o.info["index"] = json!(att.index);
    Ok(o)
}

pub fn decode_b64(data: &str) -> Result<Vec<u8>> {
    let clean: String = data.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(clean.trim_end_matches('='))
        .context("attachment data is not base64url")
}

/// The image as MCP wants it: base64 of the (pre-shrunk) bytes.
pub fn image_b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A multipart message as `messages.get?format=full` returns it.
    fn fixture() -> Value {
        json!({"id": "m1", "payload": {"mimeType": "multipart/mixed", "parts": [
            {"mimeType": "multipart/alternative", "filename": "", "body": {"size": 0}, "parts": [
                {"mimeType": "text/plain", "filename": "", "body": {"size": 2, "data": "aGk"}}]},
            {"mimeType": "image/png", "filename": "shot one.png",
             "body": {"attachmentId": "ANGj1", "size": 120_000}},
            {"mimeType": "application/pdf", "filename": "invoice.pdf",
             "body": {"attachmentId": "ANGj2", "size": 5000}},
            {"mimeType": "application/octet-stream", "filename": "",
             "body": {"attachmentId": "ANGj3", "size": 7}}]}})
    }

    fn att(name: &str, mime: &str) -> Att {
        Att {
            index: 1,
            filename: name.into(),
            mime: mime.into(),
            size: 0,
            attachment_id: None,
            inline: None,
        }
    }

    fn png(w: u32, h: u32) -> Vec<u8> {
        let img = image::RgbImage::from_fn(w, h, |x, y| {
            image::Rgb([(x % 251) as u8, (y % 241) as u8, 90])
        });
        let mut buf = std::io::Cursor::new(Vec::new());
        img.write_to(&mut buf, image::ImageFormat::Png).unwrap();
        buf.into_inner()
    }

    fn size_of(path: &Value) -> (u32, u32) {
        image::image_dimensions(path.as_str().unwrap()).unwrap()
    }

    #[test]
    fn prune_removes_only_message_folders_older_than_the_cutoff() {
        let root = std::env::temp_dir().join(format!("solomail-prune-{}", std::process::id()));
        let (old, new) = (root.join("rs").join("old"), root.join("rs").join("new"));
        make_cache_dir(&old).unwrap();
        make_cache_dir(&new).unwrap();
        std::fs::write(old.join("a.png"), b"x").unwrap();
        let cutoff = std::time::SystemTime::now() + std::time::Duration::from_secs(1);
        std::thread::sleep(std::time::Duration::from_millis(1100));
        std::fs::write(new.join("b.png"), b"y").unwrap();
        // `new` was written after the cutoff (its mtime moved with the file), `old` before
        assert_eq!(prune(&root, cutoff), 1);
        assert!(!old.exists() && new.exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn prune_leaves_folders_solomail_did_not_make() {
        let root = tempfile::tempdir().unwrap();
        let (mine, cache) = (root.path().join("work/taxes"), root.path().join("work/m1"));
        std::fs::create_dir_all(&mine).unwrap();
        std::fs::write(mine.join("2025.pdf"), b"x").unwrap();
        make_cache_dir(&mine).unwrap();
        make_cache_dir(&cache).unwrap();
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        assert_eq!(prune(root.path(), later), 1);
        assert!(mine.join("2025.pdf").is_file() && !cache.exists());
    }

    #[cfg(unix)]
    #[test]
    fn prune_does_not_follow_a_linked_account_folder() {
        let (root, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let kept = other.path().join("m1");
        make_cache_dir(&kept).unwrap();
        std::os::unix::fs::symlink(other.path(), root.path().join("work")).unwrap();
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        assert_eq!(prune(root.path(), later), 0);
        assert!(kept.is_dir(), "a folder outside the cache is not swept");
    }

    #[test]
    fn lists_attachments_from_a_message_fixture() {
        let atts = list(&fixture());
        let names: Vec<_> = atts
            .iter()
            .map(|a| (a.index, a.filename.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                (1, "shot one.png"),
                (2, "invoice.pdf"),
                (3, "attachment-3.octet-stream")
            ]
        );
        assert_eq!(atts[0].attachment_id.as_deref(), Some("ANGj1"));
        assert_eq!(atts[1].size, 5000);
        let l = listing("work", "m1", &atts);
        assert_eq!(l["attachments"][1]["mime"], "application/pdf");
        assert_eq!(select(&atts, None, Some("INVOICE")).unwrap().index, 2);
        assert_eq!(
            select(&atts, Some(1), None).unwrap().filename,
            "shot one.png"
        );
        assert!(select(&atts, Some(9), None).is_err());
        assert!(select(&atts, None, Some("zzz")).is_err());
    }

    #[test]
    fn large_png_gets_a_1200px_png_preview_with_aspect_kept() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = png(2880, 1560);
        let o = process(&att("s.png", "image/png"), &bytes, dir.path(), false).unwrap();
        let (w, h) = size_of(&o.info["preview_path"]);
        assert_eq!(w, 1200);
        assert!((i64::from(h) - 650).abs() <= 1, "height {h}");
        assert!(
            o.info["preview_path"]
                .as_str()
                .unwrap()
                .ends_with(".preview.png")
        );
        let (img, mime) = o.image.unwrap();
        assert_eq!(mime, "image/png");
        assert!(img.len() < bytes.len());
        // the original is untouched
        assert_eq!(
            std::fs::read(o.info["path"].as_str().unwrap()).unwrap(),
            bytes
        );
    }

    #[test]
    fn small_images_are_not_upscaled_and_tall_ones_are_capped_on_height() {
        let dir = tempfile::tempdir().unwrap();
        let o = process(
            &att("a.png", "image/png"),
            &png(300, 200),
            dir.path(),
            false,
        )
        .unwrap();
        assert_eq!(size_of(&o.info["preview_path"]), (300, 200));
        let o = process(
            &att("b.png", "image/png"),
            &png(600, 2400),
            dir.path(),
            false,
        )
        .unwrap();
        assert_eq!(size_of(&o.info["preview_path"]), (300, 1200));
    }

    #[test]
    fn jpeg_stays_jpeg_and_full_returns_the_original() {
        let dir = tempfile::tempdir().unwrap();
        let img = image::RgbImage::from_fn(1800, 900, |x, y| {
            image::Rgb([(x / 8) as u8, (y / 4) as u8, 7])
        });
        let mut buf = std::io::Cursor::new(Vec::new());
        img.write_to(&mut buf, image::ImageFormat::Jpeg).unwrap();
        let bytes = buf.into_inner();
        let o = process(&att("p.JPG", "image/jpeg"), &bytes, dir.path(), false).unwrap();
        assert!(
            o.info["preview_path"]
                .as_str()
                .unwrap()
                .ends_with(".preview.jpg")
        );
        assert_eq!(o.image.as_ref().unwrap().1, "image/jpeg");
        assert_eq!(size_of(&o.info["preview_path"]).0, 1200);
        let o = process(&att("p.JPG", "image/jpeg"), &bytes, dir.path(), true).unwrap();
        assert_eq!(o.image.unwrap().0, bytes);
    }

    #[test]
    fn no_base64_of_the_original_in_the_text_result() {
        let dir = tempfile::tempdir().unwrap();
        let bytes = png(1600, 900);
        let o = process(&att("s.png", "image/png"), &bytes, dir.path(), false).unwrap();
        let text = o.info.to_string();
        let std_b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        assert!(text.len() < 1500, "{} chars", text.len());
        assert!(!text.contains(&std_b64[..200]));
        let blocks = crate::mcp::attachment_blocks(o);
        assert_eq!(blocks.len(), 2, "one text block, one image block");
    }

    #[test]
    fn originals_are_never_overwritten_and_names_cannot_escape() {
        let dir = tempfile::tempdir().unwrap();
        let a = save_original(dir.path(), "x.txt", b"one").unwrap();
        let same = save_original(dir.path(), "x.txt", b"one").unwrap();
        let other = save_original(dir.path(), "x.txt", b"two").unwrap();
        assert_eq!(a, same);
        assert_eq!(other.file_name().unwrap(), "x (1).txt");
        assert_eq!(std::fs::read(&a).unwrap(), b"one");
        let evil = save_original(dir.path(), "../../etc/passwd", b"z").unwrap();
        assert_eq!(evil.parent().unwrap(), dir.path());
    }

    #[test]
    fn previews_and_pdf_text_never_replace_a_file_that_was_there() {
        let dir = tempfile::tempdir().unwrap();
        let mine =
            ["shot.preview.png", "invoice.txt", "invoice.pdf.txt"].map(|n| dir.path().join(n));
        for f in &mine {
            std::fs::write(f, b"mine").unwrap();
        }
        let o = process(
            &att("shot.png", "image/png"),
            &png(30, 20),
            dir.path(),
            false,
        )
        .unwrap();
        assert_eq!(size_of(&o.info["preview_path"]), (30, 20));
        // not through `process`: that needs pdftotext, which a build machine may lack
        let pages = ["Invoice number 4711".to_string()];
        let (text, _) = save_pdf_text(&dir.path().join("invoice.pdf"), &pages).unwrap();
        assert_eq!(std::fs::read(&text).unwrap(), pages[0].as_bytes());
        assert_eq!(
            save_pdf_text(&dir.path().join("invoice.pdf"), &pages)
                .unwrap()
                .0,
            text,
            "a second fetch reuses the file"
        );
        for f in &mine {
            assert_eq!(std::fs::read(f).unwrap(), b"mine", "{}", f.display());
        }
    }

    /// A one-page PDF with a text layer, hand-written; pdftotext rebuilds the xref itself.
    fn pdf_with(text: &str) -> Vec<u8> {
        // Lines of 40 characters, so that the text stays on the page.
        let lines: Vec<String> = text
            .as_bytes()
            .chunks(40)
            .map(|c| format!("({}) '", String::from_utf8_lossy(c)))
            .collect();
        let stream = format!("BT /F1 6 Tf 7 TL 20 780 Td {} ET", lines.join(" "));
        format!(
            "%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n\
             2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n\
             3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R\
             /Resources<</Font<</F1 5 0 R>>>>>>endobj\n\
             4 0 obj<</Length {}>>stream\n{stream}\nendstream endobj\n\
             5 0 obj<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>endobj\n\
             trailer<</Root 1 0 R/Size 6>>\n%%EOF\n",
            stream.len()
        )
        .into_bytes()
    }

    #[test]
    fn pdf_text_comes_first_and_is_capped_unless_full() {
        if !crate::paths::on_path("pdftotext") {
            eprintln!("pdftotext missing: skipped");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let word = "Invoice number 4711 total due ";
        let long = word.repeat(150);
        let pdf = pdf_with(&long);
        let a = att("inv.pdf", "application/pdf");
        let o = process(&a, &pdf, dir.path(), false).unwrap();
        assert!(o.image.is_none());
        let text = o.info["text"].as_str().unwrap();
        assert!(text.starts_with("Invoice number 4711"));
        assert!(text.chars().count() <= TEXT_CAP);
        assert_eq!(o.info["text_truncated"], true);
        assert_eq!(o.info["pages"], 1);
        assert!(
            o.info.get("page_previews").is_none(),
            "a text page needs no preview"
        );
        assert!(Path::new(o.info["text_path"].as_str().unwrap()).is_file());
        let o = process(&a, &pdf, dir.path(), true).unwrap();
        assert_eq!(o.info["text_truncated"], false);
        assert!(o.info["text"].as_str().unwrap().len() > TEXT_CAP);
    }

    #[test]
    fn a_pdf_page_without_text_gets_a_page_preview_when_a_renderer_exists() {
        if !crate::paths::on_path("pdftotext")
            || !(crate::paths::on_path("pdftoppm") || crate::paths::on_path("mutool"))
        {
            eprintln!("pdf tools missing: skipped");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let o = process(
            &att("scan.pdf", "application/pdf"),
            &pdf_with(""),
            dir.path(),
            false,
        )
        .unwrap();
        let p = &o.info["page_previews"][0];
        assert_eq!(p["page"], 1);
        let (w, h) = size_of(&p["path"]);
        assert!(w.max(h) <= PREVIEW_PX && w.max(h) > 600, "{w}x{h}");
        let left = std::fs::read_dir(dir.path()).unwrap().flatten();
        let work = left.filter(|e| e.file_name().to_string_lossy().starts_with('.'));
        assert_eq!(work.count(), 0, "the render folder is gone");
    }
}
