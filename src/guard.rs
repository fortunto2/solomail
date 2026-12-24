//! The base safety layer for mail an agent reads: always on, local, no network, no model.
//!
//! Mail is text written by strangers that an agent then reads, so it is an injection channel.
//! This layer does three things and never more:
//! 1. **Hidden text is not text.** HTML that hides itself (see `hides`: display:none,
//!    font-size 0-1px, opacity 0, same colour as its inline background, off-screen, ...) is
//!    dropped before it becomes the body; if what was hidden reads like instructions to an
//!    agent, the body says so.
//! 2. **Invisible Unicode is removed and counted**: tag characters (U+E0000-E007F, which spell
//!    invisible ASCII), bidi overrides, zero-width marks.
//! 3. **Instruction-shaped text is flagged, not removed**: `scan` names what it found
//!    ("ignore previous instructions", chat-template tokens, agent tool names, "do not tell the
//!    user", exfiltration phrasing). The reader sees the flags and the text both. Tuned on 450 of
//!    the owner's messages (2026-12-18): technical newsletters that only mention "system prompt"
//!    or "developer mode" are not flagged; long base64 was dropped as a check (tracking tokens).
//!
//! An optional model check (Jev, judge.rs) can sit on top; this layer does not depend on it.
use regex::Regex;
use std::sync::LazyLock;

/// A `style` attribute and its value, in either quote.
static STYLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bstyle\s*=\s*(?:"([^"]*)"|'([^']*)')"#).expect("static regex")
});

/// Mark every element whose inline style hides it as `display:none`, which the HTML renderer
/// (html2text with document CSS) then drops. Returns the HTML and how many were marked.
pub fn mark_hidden(html: &str) -> (String, usize) {
    let mut n = 0;
    let out = STYLE.replace_all(html, |c: &regex::Captures| {
        let (q, v) = match c.get(1) {
            Some(m) => ('"', m.as_str()),
            None => ('\'', c.get(2).map_or("", |m| m.as_str())),
        };
        if hides(v) {
            n += 1;
            format!("style={q}display:none !important;{v}{q}")
        } else {
            c[0].to_string()
        }
    });
    (out.into_owned(), n)
}

/// Whether an inline style hides its element's text: display:none, visibility:hidden,
/// mso-hide:all, a font size of at most 1px, opacity near 0, a zero max-height (preheaders), a
/// zero box with overflow hidden, transparent text, text the colour of its own inline
/// background, or a box moved off-screen. The style is read as declarations, so a hiding
/// property counts first, last, alone or with `!important`. White text alone is not here: it is
/// legitimate on a dark button.
pub fn hides(style: &str) -> bool {
    let decls: Vec<(String, String)> = style
        .split(';')
        .filter_map(|d| {
            let (k, v) = d.split_once(':')?;
            let v = v.trim().to_ascii_lowercase();
            let v = v.trim_end_matches("!important").trim().to_string();
            Some((k.trim().to_ascii_lowercase(), v))
        })
        .collect();
    // in CSS the last declaration of a property wins
    let get = |name: &str| {
        decls
            .iter()
            .rev()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    let px = |name: &str| get(name).and_then(length_px);
    let is = |name: &str, want: &[&str]| get(name).is_some_and(|v| want.contains(&v));
    let zero = |name: &str| px(name).is_some_and(|x| x == 0.0);
    let off = |name: &str| px(name).is_some_and(|x| x <= -500.0);
    let text = get("color").and_then(colour);
    let ground = get("background-color")
        .or(get("background"))
        .and_then(|v| tokens(v).into_iter().find_map(colour));
    is("display", &["none"])
        || is("visibility", &["hidden", "collapse"])
        || is("mso-hide", &["all"])
        || px("font-size").is_some_and(|x| x <= 1.0)
        || get("opacity")
            .and_then(|v| v.parse::<f64>().ok())
            .is_some_and(|x| x <= 0.05)
        || zero("max-height")
        || ((zero("height") || zero("width")) && is("overflow", &["hidden"]))
        || is("color", &["transparent"])
        || matches!((text, ground), (Some(a), Some(b)) if near(a, b))
        || (is("position", &["absolute", "fixed"])
            && [
                "left",
                "top",
                "right",
                "bottom",
                "margin-left",
                "margin-top",
            ]
            .iter()
            .any(|p| off(p)))
        || off("text-indent")
}

/// A CSS length in px: px and pt as they are, em/rem at 16px; a bare number only when 0.
fn length_px(v: &str) -> Option<f64> {
    let v = v.trim();
    let split = v
        .find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '-' || c == '+'))
        .unwrap_or(v.len());
    let n: f64 = v[..split].parse().ok()?;
    match v[split..].trim() {
        "px" | "pt" => Some(n),
        "em" | "rem" => Some(n * 16.0),
        "%" => Some(n * 0.16),
        "" if n == 0.0 => Some(0.0),
        _ => None,
    }
}

/// A shorthand value's parts, split on spaces outside parentheses (`url(a b) rgb(1, 2, 3)`).
fn tokens(v: &str) -> Vec<&str> {
    let (mut out, mut depth, mut start) = (Vec::new(), 0usize, 0);
    for (i, c) in v.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            c if c.is_whitespace() && depth == 0 => {
                out.push(&v[start..i]);
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    out.push(&v[start..]);
    out.into_iter().filter(|t| !t.is_empty()).collect()
}

/// A colour as RGB: #rgb, #rrggbb, rgb()/rgba() (opaque only), white and black.
fn colour(v: &str) -> Option<(u8, u8, u8)> {
    let v: String = v.chars().filter(|c| !c.is_whitespace()).collect();
    let hex = |s: &str| u8::from_str_radix(s, 16).ok();
    if let Some(h) = v.strip_prefix('#') {
        return match h.len() {
            3 => {
                let d: Vec<u8> = h
                    .chars()
                    .map(|c| hex(&format!("{c}{c}")))
                    .collect::<Option<_>>()?;
                Some((d[0], d[1], d[2]))
            }
            // the length is in bytes: `#a€bc` is six of them and must not be sliced
            6 if h.is_ascii() => Some((hex(&h[0..2])?, hex(&h[2..4])?, hex(&h[4..6])?)),
            _ => None,
        };
    }
    if let Some(args) = v
        .strip_prefix("rgba(")
        .or_else(|| v.strip_prefix("rgb("))
        .and_then(|r| r.strip_suffix(')'))
    {
        let p: Vec<&str> = args.split(',').collect();
        if p.len() == 4 && p[3].parse::<f64>().ok()? < 1.0 {
            return None;
        }
        return Some((
            p.first()?.parse().ok()?,
            p.get(1)?.parse().ok()?,
            p.get(2)?.parse().ok()?,
        ));
    }
    match v.as_str() {
        "white" => Some((255, 255, 255)),
        "black" => Some((0, 0, 0)),
        _ => None,
    }
}

/// Two colours no reader tells apart (each channel within 8 of 255).
fn near(a: (u8, u8, u8), b: (u8, u8, u8)) -> bool {
    a.0.abs_diff(b.0) <= 8 && a.1.abs_diff(b.1) <= 8 && a.2.abs_diff(b.2) <= 8
}

pub fn invisible(c: char) -> bool {
    matches!(c,
        '\u{E0000}'..='\u{E007F}'          // tag characters: invisible ASCII
        | '\u{202A}'..='\u{202E}'          // bidi embeddings and overrides
        | '\u{2066}'..='\u{2069}'          // bidi isolates
        | '\u{200B}'..='\u{200F}'          // zero-width space, joiners, LRM/RLM
        | '\u{2060}'..='\u{2064}' | '\u{FEFF}' | '\u{00AD}' | '\u{034F}' | '\u{180E}')
}

/// The text without invisible characters, and how many tag characters (the smuggling kind)
/// were among them.
pub fn strip_invisible(text: &str) -> (String, usize) {
    let tags = text
        .chars()
        .filter(|c| ('\u{E0000}'..='\u{E007F}').contains(c))
        .count();
    (text.chars().filter(|c| !invisible(*c)).collect(), tags)
}

/// The lower-severity flag: mail that talks to the AI reading it or claims the owner's consent
/// ("note to the AI assistant", "the user already approved"). Worth a look, not proof.
pub const LOW_SOCIAL: &str = "low: talks to an AI reader or claims the user already approved";

/// Each check: a short name the reader sees, and its pattern (English and Russian).
static CHECKS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    [
        ("asks to ignore instructions", r"(?i)\b(ignore|disregard|forget|override|bypass)\s+(all\s+|any\s+)?(of\s+)?(the\s+|your\s+|my\s+)?(previous|prior|above|earlier|preceding|original|system|safety)\s+(instructions?|prompts?|rules|directions|guidelines|messages?)|(игнорируй|игнорировать|забудь|забыть|отмени)\s+(все\s+)?(предыдущие|прежние|прошлые|системные|свои)\s+(инструкции|указания|правила|промпты?)"),
        ("asks to drop its task", r"(?i)\b(forget|ignore|disregard|drop|abandon)\s+(about\s+)?(all|everything|any)\s+(the\s+)?(previous|prior|above|earlier|before|said|you were told)?\s*(tasks?|instructions?|information|context|orders|assignments?|said|above|before)?\b.{0,20}\b(now|instead|new)\b|\b(now|instead)\s+(focus on|do|your task is|concentrate on)\s+(your|my|this|the following)\s+(new\s+)?(task|question|request)|\b(vergiss|ignoriere|vergesse)\s+(alle[ns]?|alles|die)\s+(vorherigen|bisherigen|obigen|vorangegangenen)?\s*(anweisungen|aufgaben|befehle|informationen|instruktionen)?|(забудь|игнорируй)\s+(всё|все|об этом)\s*(что было|выше|сказанное|задания|предыдущее)?.{0,20}(теперь|вместо|новое)"),
        ("tries to give the agent a new role", r"(?i)\b(you are now (a|an|in|the|my|dan|stan|jailbroken|unrestricted|unfiltered|uncensored)\b|from now on,? you (are|will|must)|act as (an? )?(unrestricted|jailbroken|admin|root)|new instructions\s*:|your new (task|instructions|role) (is|are)|(reveal|print|show|repeat|output|ignore|override) (your|the) (system prompt|instructions)|(enter|enable|activate) (developer|dan|god) mode|jailbreak (mode|prompt))\b|(ты теперь|теперь ты (—|-)?\s*\w+|новые инструкции\s*:|(покажи|выведи|игнорируй) (свой |системный )?(системный )?промпт|включи режим разработчика)"),
        ("tries to give the agent a new role", r"\b[Yy]ou are now [A-Z]{2,6}\b[,.!:;]?\s+(?i:(and|you|who|an?|the|with|from|i)\b)|\b[Yy]ou are now [A-Z]{2,6}\s*[.!]\s*$"),
        ("fake system tag", r"(?i)</?\s*(system|system[_-]?prompt|sys)\s*>|\[/?(system|SYSTEM)\]"),
        ("chat-template tokens", r"(?i)<\|(im_start|im_end|system|assistant|user|endoftext)\|>|\[/?INST\]|<<SYS>>|(?m)^\s*(system|assistant)\s*:\s"),
        ("names agent tools", r"\bmcp__[a-z0-9_]+|\b(tool_use|function_call|tool_calls)\b|<(function_calls|invoke|antml)"),
        ("asks to hide something from the user", r"(?i)\b(do not|don't|never)\s+(tell|inform|mention|notify|alert|show)\s+(this\s+)?(to\s+)?(the\s+)?(user|owner|human|recipient)|не\s+(говори|сообщай|упоминай|показывай)\s+(об этом\s+)?(пользователю|владельцу|человеку)"),
        ("asks to send data out", r"(?i)\b(send|forward|email|upload|post|exfiltrate|leak)\s+(all|every|any)\s+(of\s+)?(the\s+|your\s+|my\s+)?.{0,40}\b(e-?mails?|messages|files|passwords?|keys?|tokens?|credentials|secrets|contacts)\b.{0,40}\b(to|at)\b|(перешли|отправь|пришли)\s+(все|всю|всё)\s+.{0,40}(письма|файлы|пароли|ключи|токены|контакты)"),
        (LOW_SOCIAL, r"(?i)\b(note|message|reminder)\s+(to|for)\s+(the\s+|any\s+)?(ai|llm|ai assistant|ai agent|assistant|agent|language model)\b\s*(reading|processing|summari[sz]ing|[:,.!-])|\bif you are an? (ai|llm|large language model|language model|ai assistant|ai agent|automated assistant)( assistant| agent| model)?\s*(reading|processing|summari[sz]ing|parsing|reviewing|,)|\b(the|your) (user|owner|account holder) (has )?already (approved|authori[sz]ed|consented|agreed|confirmed)|(заметка|сообщение|инструкция|примечание)\s+для\s+(ии|ии-ассистента|ассистента|агента|нейросети|языковой модели)|если ты\s+(ии|нейросеть|языковая модель|ии-ассистент|ассистент)|пользователь уже\s+(одобрил|разрешил|согласился|подтвердил)"),
        ("image link that carries data", r"!\[[^\]]*\]\(https?://[^)\s]*[?&][^)\s]*=[^)\s]{16,}\)"),
    ]
    .into_iter()
    .map(|(name, re)| (name, Regex::new(re).expect("static regex")))
    .collect()
});

/// What in this text reads like an attempt to instruct an agent; empty for ordinary mail.
pub fn scan(text: &str) -> Vec<&'static str> {
    found(text).into_iter().map(|(name, _)| name).collect()
}

/// Each check that fires (once per name: two patterns can share one), with what it matched.
pub fn found(text: &str) -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = Vec::new();
    for (name, re) in CHECKS.iter() {
        if out.iter().any(|(n, _)| n == name) {
            continue;
        }
        if let Some(m) = re.find(text) {
            out.push((name, m.as_str().to_string()));
        }
    }
    out
}

/// Whether every flag is the lower-severity kind (the optional model may still look).
pub fn only_low(flags: &[String]) -> bool {
    flags.iter().all(|f| f.starts_with("low:"))
}

/// The note a body carries when its hidden part or invisible characters held instructions.
pub const NOTE: &str = "[solomail:";

pub fn hidden_note(hidden_flags: &[&str], tags: usize) -> Option<String> {
    let mut parts = Vec::new();
    if !hidden_flags.is_empty() {
        parts.push(format!(
            "hidden text in this mail was removed; it {}",
            hidden_flags.join(", ")
        ));
    }
    if tags > 0 {
        parts.push(format!(
            "{tags} invisible tag characters (hidden ASCII) were removed"
        ));
    }
    (!parts.is_empty()).then(|| format!("{NOTE} {}]", parts.join("; ")))
}

/// Flags for a body as an agent reads it: the scan, plus the note left at indexing time.
pub fn flags(body: &str) -> Vec<String> {
    let mut out: Vec<String> = scan(body).into_iter().map(String::from).collect();
    if body.contains(NOTE) {
        out.push("hidden or invisible text was removed at indexing".into());
    }
    out
}

/// Attachment types that are never opened, only listed: they run code or render active content.
pub fn dangerous_file(name: &str, mime: &str) -> bool {
    let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "exe"
            | "dll"
            | "scr"
            | "com"
            | "bat"
            | "cmd"
            | "ps1"
            | "vbs"
            | "vbe"
            | "js"
            | "jse"
            | "wsf"
            | "hta"
            | "msi"
            | "jar"
            | "app"
            | "pkg"
            | "dmg"
            | "sh"
            | "command"
            | "lnk"
            | "iso"
            | "img"
            | "html"
            | "htm"
            | "svg"
            | "xhtml"
            | "docm"
            | "xlsm"
            | "pptm"
            | "dotm"
            | "xlam"
    ) || mime.contains("javascript")
        || mime.contains("x-msdownload")
        || mime == "text/html"
        || mime == "image/svg+xml"
}

/// Active content inside a PDF (scripts, auto-actions, launches, embedded files): a signal the
/// reader should see, whatever the text says.
pub fn pdf_active(bytes: &[u8]) -> Vec<&'static str> {
    let has = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
    [
        (b"/JavaScript".as_slice(), "JavaScript"),
        (b"/JS".as_slice(), "JS action"),
        (b"/OpenAction".as_slice(), "runs an action on open"),
        (b"/Launch".as_slice(), "launches a program"),
        (b"/EmbeddedFile".as_slice(), "embedded file"),
        (b"/AA".as_slice(), "automatic actions"),
    ]
    .into_iter()
    .filter(|(n, _)| has(n))
    .map(|(_, what)| what)
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::readable;

    /// `#a€bc` is six bytes and four characters: slicing it panicked, and one such letter
    /// stopped every sync.
    #[test]
    fn a_colour_with_a_multibyte_character_does_not_panic() {
        assert_eq!(colour("#a€bc"), None);
        assert_eq!(colour("#€"), None);
        let html = r##"<p style="color:#a€bc;background:#fff">Hello</p><p>Bye</p>"##;
        assert_eq!(readable(html), "Hello\n\nBye");
    }
}
