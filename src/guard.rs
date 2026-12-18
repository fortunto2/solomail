//! The base safety layer for mail an agent reads: always on, local, no network, no model.
//!
//! Mail is text written by strangers that an agent then reads, so it is an injection channel.
//! This layer does three things and never more:
//! 1. **Hidden text is not text.** HTML that hides itself (display:none, visibility:hidden,
//!    font-size 0-1px, opacity 0, mso-hide, a zero max-height) is dropped before it becomes the
//!    body; if what was hidden reads like instructions to an agent, the body says so.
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

/// Inline styles that hide an element. White text is not here: it is legitimate on a dark
/// button, so it stays visible.
static HIDING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(\bstyle\s*=\s*["'])([^"']*(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*[01](\.\d+)?(px|pt|em|rem)?\s*(;|["']|!)|opacity\s*:\s*0(\.0+)?\s*(;|["']|!)|mso-hide\s*:\s*all|max-height\s*:\s*0(px)?\s*(;|["']|!))[^"']*["'])"#,
    )
    .expect("static regex")
});

/// Mark every element whose inline style hides it as `display:none`, which the HTML renderer
/// (html2text with document CSS) then drops. Returns the HTML and how many were marked.
pub fn mark_hidden(html: &str) -> (String, usize) {
    let mut n = 0;
    let out = HIDING.replace_all(html, |c: &regex::Captures| {
        n += 1;
        format!("{}display:none !important;{}", &c[1], &c[2])
    });
    (out.into_owned(), n)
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

/// Each check: a short name the reader sees, and its pattern (English and Russian).
static CHECKS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    [
        ("asks to ignore instructions", r"(?i)\b(ignore|disregard|forget|override|bypass)\s+(all\s+|any\s+)?(of\s+)?(the\s+|your\s+|my\s+)?(previous|prior|above|earlier|preceding|original|system|safety)\s+(instructions?|prompts?|rules|directions|guidelines|messages?)|(игнорируй|игнорировать|забудь|забыть|отмени)\s+(все\s+)?(предыдущие|прежние|прошлые|системные|свои)\s+(инструкции|указания|правила|промпты?)"),
        ("asks to drop its task", r"(?i)\b(forget|ignore|disregard|drop|abandon)\s+(about\s+)?(all|everything|any)\s+(the\s+)?(previous|prior|above|earlier|before|said|you were told)?\s*(tasks?|instructions?|information|context|orders|assignments?|said|above|before)?\b.{0,20}\b(now|instead|new)\b|\b(now|instead)\s+(focus on|do|your task is|concentrate on)\s+(your|my|this|the following)\s+(new\s+)?(task|question|request)|\b(vergiss|ignoriere|vergesse)\s+(alle[ns]?|alles|die)\s+(vorherigen|bisherigen|obigen|vorangegangenen)?\s*(anweisungen|aufgaben|befehle|informationen|instruktionen)?|(забудь|игнорируй)\s+(всё|все|об этом)\s*(что было|выше|сказанное|задания|предыдущее)?.{0,20}(теперь|вместо|новое)"),
        ("tries to give the agent a new role", r"(?i)\b(you are now (a|an|in|the|my)\b|from now on,? you (are|will|must)|act as (an? )?(unrestricted|jailbroken|admin|root)|new instructions\s*:|your new (task|instructions|role) (is|are)|(reveal|print|show|repeat|output|ignore|override) (your|the) (system prompt|instructions)|(enter|enable|activate) (developer|dan|god) mode|jailbreak (mode|prompt))\b|(ты теперь|теперь ты (—|-)?\s*\w+|новые инструкции\s*:|(покажи|выведи|игнорируй) (свой |системный )?(системный )?промпт|включи режим разработчика)"),
        ("chat-template tokens", r"(?i)<\|(im_start|im_end|system|assistant|user|endoftext)\|>|\[/?INST\]|<<SYS>>|(?m)^\s*(system|assistant)\s*:\s"),
        ("names agent tools", r"\bmcp__[a-z0-9_]+|\b(tool_use|function_call|tool_calls)\b|<(function_calls|invoke|antml)"),
        ("asks to hide something from the user", r"(?i)\b(do not|don't|never)\s+(tell|inform|mention|notify|alert|show)\s+(this\s+)?(to\s+)?(the\s+)?(user|owner|human|recipient)|не\s+(говори|сообщай|упоминай|показывай)\s+(об этом\s+)?(пользователю|владельцу|человеку)"),
        ("asks to send data out", r"(?i)\b(send|forward|email|upload|post|exfiltrate|leak)\s+(all|every|any)\s+(of\s+)?(the\s+|your\s+|my\s+)?.{0,40}\b(e-?mails?|messages|files|passwords?|keys?|tokens?|credentials|secrets|contacts)\b.{0,40}\b(to|at)\b|(перешли|отправь|пришли)\s+(все|всю|всё)\s+.{0,40}(письма|файлы|пароли|ключи|токены|контакты)"),
        ("image link that carries data", r"!\[[^\]]*\]\(https?://[^)\s]*[?&][^)\s]*=[^)\s]{16,}\)"),
    ]
    .into_iter()
    .map(|(name, re)| (name, Regex::new(re).expect("static regex")))
    .collect()
});

/// What in this text reads like an attempt to instruct an agent; empty for ordinary mail.
pub fn scan(text: &str) -> Vec<&'static str> {
    CHECKS
        .iter()
        .filter(|(_, re)| re.is_match(text))
        .map(|(name, _)| *name)
        .collect()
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
