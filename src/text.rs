//! Query text: ё folded into е (unicode61 lowercases but does not fold it), and
//! words turned into FTS5 terms, stemmed to a prefix with Snowball (Russian and
//! English). Adapted from solograph's text.rs (github.com/fortunto2/solograph).

use std::sync::LazyLock;

use regex::Regex;
use rust_stemmers::{Algorithm, Stemmer};

static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\w+").expect("static regex"));
static RU: LazyLock<Stemmer> = LazyLock::new(|| Stemmer::create(Algorithm::Russian));
static EN: LazyLock<Stemmer> = LazyLock::new(|| Stemmer::create(Algorithm::English));

pub fn fold(text: &str) -> String {
    text.replace('ё', "е").replace('Ё', "Е")
}

/// Lowercase in every script, ё as е: how two names are compared. SQLite's own
/// `lower()` and LIKE fold ASCII only.
pub fn folded(text: &str) -> String {
    fold(&text.to_lowercase())
}

/// Whether `text` holds the words of `query` as whole words, side by side. False for a
/// query without a letter or a digit.
pub fn has_words(text: &str, query: &str) -> bool {
    fn words(s: &str) -> Vec<&str> {
        s.split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
            .collect()
    }
    let query = words(query);
    !query.is_empty() && words(text).windows(query.len()).any(|w| w == query)
}

/// Any of the words: an FTS5 OR-query. BM25 ranks more and rarer matches higher.
pub fn match_expression(query: &str) -> String {
    unique_terms(query).join(" OR ")
}

/// Every word required: the first, stricter pass of a search.
pub fn all_terms(text: &str) -> String {
    unique_terms(text).join(" AND ")
}

/// A token of a strict query: one word as `term` has it, several as a phrase, exactly as
/// written and side by side. Empty when it holds no word.
pub fn row_of_words(token: &str) -> String {
    let folded = folded(token);
    let words: Vec<&str> = WORD
        .find_iter(&folded)
        .map(|m| m.as_str())
        .filter(|w| w.contains(char::is_alphanumeric))
        .collect();
    match words[..] {
        [] => String::new(),
        [word] => term(word),
        _ => format!("\"{}\"", words.join(" ")),
    }
}

fn unique_terms(text: &str) -> Vec<String> {
    let folded = folded(text);
    let mut terms: Vec<String> = Vec::new();
    for m in WORD.find_iter(&folded) {
        let t = term(m.as_str());
        if !terms.contains(&t) {
            terms.push(t);
        }
    }
    terms
}

/// Short words and words with digits stay whole; the rest become the longest
/// prefix the word shares with its stem ("invoices" → "invoic"*), since a
/// Snowball stem is not always a prefix and a prefix query needs one.
fn term(token: &str) -> String {
    if token.chars().count() < 3 || token.chars().any(char::is_numeric) {
        return format!("\"{token}\"");
    }
    let cyrillic = token.chars().any(|c| ('а'..='я').contains(&c));
    let stemmed = if cyrillic {
        RU.stem(token)
    } else {
        EN.stem(token)
    };
    let prefix: String = stemmed
        .chars()
        .zip(token.chars())
        .take_while(|(a, b)| a == b)
        .map(|(a, _)| a)
        .collect();
    if prefix.chars().count() >= 3 {
        format!("\"{prefix}\"*")
    } else {
        format!("\"{token}\"")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terms_stem_fold_and_keep_short_words() {
        assert_eq!(all_terms("Счёт invoices"), "\"счет\"* AND \"invoic\"*");
        assert_eq!(
            match_expression("песочнице 2026 ai"),
            "\"песочниц\"* OR \"2026\" OR \"ai\""
        );
    }
}
