//! The text of a letter: as the owner reads it before it goes, as the owner changed it in the
//! window, and as it is written for Gmail.

use std::sync::LazyLock;

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use regex::Regex;

/// The headers of a letter that is one plain text, less those that say how it is written; None
/// for a letter with an HTML version or a file, whose text is not the whole of it.
fn plain(raw: &str) -> Option<String> {
    use mail_parser::{MessageParser, PartKind};
    let m = MessageParser::default().parse(raw)?;
    let mut parts = m.parts();
    let only = parts.next()?;
    let text = only.content_type().is_none_or(|t| {
        t.ctype().eq_ignore_ascii_case("text")
            && t.subtype().is_none_or(|s| s.eq_ignore_ascii_case("plain"))
    });
    let file = only
        .content_disposition()
        .is_some_and(|d| !d.ctype().eq_ignore_ascii_case("inline"))
        || only.attachment_name().is_some();
    if parts.next().is_some() || !text || file || !matches!(only.kind(), PartKind::Text) {
        return None;
    }
    let raw = raw.replace("\r\n", "\n");
    let head = raw
        .split_once("\n\n")
        .map_or(raw.as_str(), |(head, _)| head);
    let (mut out, mut keep) = (String::new(), true);
    for line in head.lines() {
        if !line.starts_with([' ', '\t']) {
            let name = line.split_once(':')?.0.trim_end().to_lowercase();
            keep = !name.starts_with("content-") && name != "mime-version";
        }
        if keep {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    Some(out)
}

/// Whether the owner may change the text in the window.
pub(super) fn editable(raw: &[u8]) -> bool {
    std::str::from_utf8(raw).is_ok_and(|raw| plain(raw).is_some())
}

/// The same letter with another text.
pub(super) fn with_text(raw: &[u8], text: &str) -> Result<String> {
    ensure!(
        !text.trim().is_empty(),
        "the text was deleted in the window"
    );
    let head = std::str::from_utf8(raw).ok().and_then(plain);
    Ok(
        head.context("a letter with more than plain text cannot be changed in the window")?
            + &written(text),
    )
}

/// A plain text as it ends a letter: the headers that say how it is written, and itself.
pub(super) fn written(text: &str) -> String {
    let mut raw = "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n".to_string();
    let text = super::lf(text).replace('\n', "\r\n");
    // 57 bytes give exactly 76 base64 characters per MIME line.
    for chunk in text.as_bytes().chunks(57) {
        STANDARD.encode_string(chunk, &mut raw);
        raw.push_str("\r\n");
    }
    raw
}

/// What a draft says: the HTML version where there is one, which most readers see, and the plain
/// one below it when its words are others. Both leave, so the owner has to see both.
pub(super) fn body(m: &mail_parser::Message) -> String {
    use mail_parser::{MessagePart, PartKind, decoders::html::html_to_text};
    let read = |p: MessagePart| {
        let text = p.text()?;
        Some(match p.kind() {
            PartKind::Html => html_to_text(&text),
            _ => text.into_owned(),
        })
    };
    let html = m
        .html_body()
        .filter_map(read)
        .collect::<Vec<_>>()
        .join("\n");
    let plain = m
        .text_body()
        .filter_map(read)
        .collect::<Vec<_>>()
        .join("\n");
    if words_of(&html) == words_of(&plain) {
        return html;
    }
    format!("{html}\n\n--- The plain-text version of this letter says: ---\n{plain}")
}

/// The words of a text, less what a mail client writes for a link, a picture or bold in plain
/// text. A number keeps its signs: `$1.00` is not `$1,00`, nor `-$100` a hundred.
fn words_of(text: &str) -> Vec<String> {
    static MARKS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"<(?:https?://|mailto:)[^>]*>|\[image: [^\]]*\]").expect("static regex")
    });
    // The asterisks of `*bold*` go, that of `1*20` stays.
    static BOLD: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(^|\D)\*+|\*+(\D|$)").expect("static regex"));
    let text = MARKS.replace_all(text, " ").to_lowercase();
    let text = BOLD.replace_all(&text, "$1$2");
    let mut out = Vec::new();
    for word in text.split_whitespace() {
        if word.contains(char::is_numeric) || "-−–+%$€£¥₽₺₴₹".contains(word) {
            let whole = word.trim_end_matches(['.', ',', ';', ':', '!', '?']);
            out.push(whole.to_string());
        } else {
            let parts = word.split(|c: char| !c.is_alphanumeric());
            out.extend(parts.filter(|w| !w.is_empty()).map(String::from));
        }
    }
    out
}
