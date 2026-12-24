//! The text of a draft as the owner reads it before it goes.

use std::sync::LazyLock;

use regex::Regex;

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
    let text = MARKS.replace_all(text, " ").replace('*', "").to_lowercase();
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
