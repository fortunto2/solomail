//! `solomail auth`: is mail from your own domains (and, on request, your
//! correspondents' domains) hard to forge? The same lookups a receiving server
//! makes, over public DNS (DNS-over-HTTPS): SPF, DMARC, and the DKIM keys under
//! common selectors, with their sizes.
//!
//! The method is the one of the DKIM census (SuperDuperAI, December 2026,
//! `mail-auth-check`): a key under 1024 bits can be factored for about a hundred
//! dollars of cloud time; 1024-bit RSA has been below RFC 8301's floor since
//! 2018. Keys that one provider publishes for many customers come from the
//! census's public list (`shared-keys.json`): a copy is built in, and a newer
//! one is fetched at most once a week into `~/.solo/mail/shared-keys.json`.
//! `SOLOMAIL_SHARED_KEYS_URL` points elsewhere; `off` stops the fetch.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Result, bail};
use base64::Engine;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Common DKIM selectors: a selector cannot be listed, only guessed.
pub const SELECTORS: &[&str] = &[
    "20161025",
    "20210112",
    "20230601",
    "a1",
    "amazonses",
    "cf2024-1",
    "cm",
    "default",
    "default1",
    "dk",
    "dkim",
    "dkim1",
    "dkim2",
    "email",
    "everlytickey1",
    "everlytickey2",
    "fm1",
    "fm2",
    "fm3",
    "google",
    "google2048",
    "hs1",
    "hs2",
    "k1",
    "k2",
    "k3",
    "key1",
    "key2",
    "krs",
    "mail",
    "mail1",
    "mail2",
    "mailjet",
    "mailo",
    "mandrill",
    "ml",
    "mta",
    "mte1",
    "mte2",
    "mx",
    "mxvault",
    "pm",
    "protonmail",
    "protonmail2",
    "protonmail3",
    "s1",
    "s1024",
    "s2",
    "s2048",
    "selector",
    "selector1",
    "selector2",
    "sig1",
    "sm",
    "smtp",
    "smtp1",
    "zendesk1",
    "zendesk2",
];

/// Domains whose mail setup belongs to a big provider, not to the account holder.
pub const FREEMAIL: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "yahoo.com",
    "icloud.com",
    "me.com",
    "mail.ru",
    "yandex.ru",
    "proton.me",
    "protonmail.com",
];

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(8)))
        .http_status_as_error(false)
        .build()
        .into()
}

/// Records of `kind` (16 TXT, 15 MX) at `name`. None when the lookup failed.
fn dns(agent: &ureq::Agent, name: &str, kind: u16) -> Option<Vec<String>> {
    let mut resp = agent
        .get("https://cloudflare-dns.com/dns-query")
        .header("accept", "application/dns-json")
        .query("name", name)
        .query("type", kind.to_string())
        .call()
        .ok()?;
    let v: Value = resp.body_mut().read_json().ok()?;
    match v["Status"].as_i64() {
        Some(0) | Some(3) => {}
        _ => return None,
    }
    Some(
        v["Answer"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|a| a["type"].as_u64() == Some(kind as u64))
            .filter_map(|a| a["data"].as_str())
            .map(|d| {
                if kind == 16 {
                    unquote(d)
                } else {
                    d.to_string()
                }
            })
            .collect(),
    )
}

/// A TXT answer as DNS-over-HTTPS gives it, `"part one" "part two"`, joined.
fn unquote(data: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    let mut chars = data.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => inside = !inside,
            '\\' if inside => {
                if let Some(n) = chars.next() {
                    out.push(n);
                }
            }
            _ if inside => out.push(c),
            _ => {}
        }
    }
    if out.is_empty() {
        data.to_string()
    } else {
        out
    }
}

fn tags(record: &str) -> HashMap<String, String> {
    record
        .split(';')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (k.trim().to_lowercase(), v.split_whitespace().collect()))
        .collect()
}

/// One DER element at the start of `b`: (tag, content, rest).
fn der(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, b) = b.split_first()?;
    let (&first, mut b) = b.split_first()?;
    let len = if first < 0x80 {
        first as usize
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || b.len() < n {
            return None;
        }
        let l = b[..n]
            .iter()
            .fold(0usize, |acc, &x| (acc << 8) | x as usize);
        b = &b[n..];
        l
    };
    if b.len() < len {
        return None;
    }
    Some((tag, &b[..len], &b[len..]))
}

/// The RSA modulus from a SubjectPublicKeyInfo or a bare PKCS#1 key, leading
/// zeros stripped.
pub fn rsa_modulus(key: &[u8]) -> Option<Vec<u8>> {
    let (tag, body, _) = der(key)?;
    if tag != 0x30 {
        return None;
    }
    let (t1, c1, rest) = der(body)?;
    let rsa_key: &[u8] = if t1 == 0x02 {
        body // PKCS#1: SEQUENCE { INTEGER n, INTEGER e }
    } else {
        let _ = c1; // the algorithm identifier
        let (t2, bits, _) = der(rest)?;
        if t2 != 0x03 || bits.is_empty() {
            return None;
        }
        let (t3, inner, _) = der(&bits[1..])?;
        if t3 != 0x30 {
            return None;
        }
        inner
    };
    let (tn, n, _) = der(rsa_key)?;
    if tn != 0x02 {
        return None;
    }
    let first = n.iter().position(|&x| x != 0)?;
    Some(n[first..].to_vec())
}

/// What a DKIM record holds: algorithm, size, and the sha256 of an RSA modulus.
pub fn dkim_key(record: &str) -> Value {
    let t = tags(record);
    let Some(p) = t.get("p") else {
        return json!({"err": "no p= tag"});
    };
    if p.is_empty() {
        return json!({"revoked": true});
    }
    let bare = p.trim_end_matches('=');
    let padded = format!("{bare}{}", "=".repeat((4 - bare.len() % 4) % 4));
    let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(padded) else {
        return json!({"err": "unparsable key"});
    };
    if t.get("k")
        .is_some_and(|k| k.eq_ignore_ascii_case("ed25519"))
    {
        return json!({"alg": "ed25519", "bits": 256});
    }
    match rsa_modulus(&raw) {
        Some(n) => {
            let bits = n.len() * 8 - n[0].leading_zeros() as usize;
            let fp = hex(&Sha256::digest(&n));
            json!({"alg": "rsa", "bits": bits, "fingerprint": fp})
        }
        None => json!({"err": "unparsable key"}),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub const SHARED_KEYS_URL: &str =
    "https://raw.githubusercontent.com/SuperDuperAi/dkim-census-2026/main/shared-keys.json";
const BUNDLED: &str = include_str!("shared-keys.json");
const WEEK: u64 = 7 * 86_400;

/// A list as the census publishes it: `keys` maps sha256 of a modulus to
/// `{provider, selector, bits, domains, advice}`. Anything else is not a list.
fn parse_list(text: &str) -> Option<HashMap<String, String>> {
    let v: Value = serde_json::from_str(text).ok()?;
    let keys = v["keys"].as_object()?;
    let out: HashMap<String, String> = keys
        .iter()
        .filter(|(fp, _)| fp.len() == 64 && fp.bytes().all(|b| b.is_ascii_hexdigit()))
        .filter_map(|(fp, k)| Some((fp.to_lowercase(), k["advice"].as_str()?.to_string())))
        .collect();
    (!out.is_empty()).then_some(out)
}

/// Fetch a newer list when the cached one is a week old. Quiet on failure:
/// the cached or built-in list stands.
fn refresh_list(cache: &std::path::Path) {
    let url = std::env::var("SOLOMAIL_SHARED_KEYS_URL").unwrap_or_else(|_| SHARED_KEYS_URL.into());
    if url == "off" {
        return;
    }
    let age = std::fs::metadata(cache)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .map_or(u64::MAX, |d| d.as_secs());
    if age < WEEK {
        return;
    }
    let ok = agent()
        .get(&url)
        .call()
        .ok()
        .filter(|r| r.status() == 200)
        .and_then(|mut r| r.body_mut().read_to_string().ok())
        .filter(|t| parse_list(t).is_some());
    match ok {
        Some(text) => {
            let _ = std::fs::write(cache, text);
        }
        // Not there (yet), or offline: try again in a week, not on every run.
        None if cache.exists() => {
            let _ = std::fs::File::options()
                .append(true)
                .open(cache)
                .and_then(|f| f.set_modified(std::time::SystemTime::now()));
        }
        None => {}
    }
}

/// sha256 of a modulus → what to do about that shared key: the built-in
/// list, updated by the fetched one.
pub fn shared_keys() -> HashMap<String, String> {
    let cache = crate::db_path().with_file_name("shared-keys.json");
    refresh_list(&cache);
    let mut out = parse_list(BUNDLED).unwrap_or_default();
    if let Some(newer) = std::fs::read_to_string(&cache)
        .ok()
        .and_then(|t| parse_list(&t))
    {
        out.extend(newer);
    }
    out
}

/// Check one domain: the census's rules, in its words.
pub fn check(domain: &str, shared: &HashMap<String, String>) -> Result<Value> {
    let a = agent();
    let mut findings: Vec<String> = Vec::new();
    let mx = dns(&a, domain, 15);
    let Some(mx) = mx else {
        bail!("{domain}: DNS lookup failed");
    };
    let mx: Vec<String> = mx
        .iter()
        .filter_map(|r| r.split_whitespace().nth(1))
        .map(|h| h.trim_end_matches('.').to_string())
        // A null MX (`0 .`, RFC 7505) says the domain takes no mail.
        .filter(|h| !h.is_empty())
        .collect();
    let root = dns(&a, domain, 16).unwrap_or_default();
    let spf: Vec<&String> = root
        .iter()
        .filter(|r| r.to_lowercase().starts_with("v=spf1"))
        .collect();
    if spf.len() > 1 {
        findings.push(format!(
            "{} SPF records: receivers treat this as an error (permerror). Merge into one.",
            spf.len()
        ));
    } else if spf.is_empty() {
        findings.push(if mx.is_empty() {
            "no SPF record: add `v=spf1 -all` if the domain sends no mail.".into()
        } else {
            "no SPF record.".into()
        });
    } else if spf[0].trim_end().ends_with("+all") {
        findings.push("SPF ends in +all: anyone may send as this domain.".into());
    }
    let dmarc: Option<String> = dns(&a, &format!("_dmarc.{domain}"), 16)
        .unwrap_or_default()
        .into_iter()
        .find(|r| r.to_lowercase().starts_with("v=dmarc1"));
    match &dmarc {
        None => findings.push(
            "no DMARC record: add `v=DMARC1; p=none; rua=mailto:...` and move to quarantine/reject."
                .into(),
        ),
        Some(d) if !d.replace(' ', "").to_lowercase().contains("rua=") && !mx.is_empty() => {
            findings.push(
                "DMARC has no rua= address: nobody receives the reports that show who sends as this domain."
                    .into(),
            )
        }
        _ => {}
    }
    // *._domainkey answers every selector; its answer is not a real key.
    let wildcard = dns(
        &a,
        &format!("zz-no-such-selector-7q._domainkey.{domain}"),
        16,
    )
    .unwrap_or_default();
    let next = AtomicUsize::new(0);
    let mut recs: Vec<(String, Vec<String>)> = Vec::new();
    std::thread::scope(|s| {
        let hs: Vec<_> = (0..12)
            .map(|_| {
                s.spawn(|| {
                    let a = agent();
                    let mut mine = Vec::new();
                    while let Some(sel) = SELECTORS.get(next.fetch_add(1, Ordering::Relaxed)) {
                        let r =
                            dns(&a, &format!("{sel}._domainkey.{domain}"), 16).unwrap_or_default();
                        mine.push((sel.to_string(), r));
                    }
                    mine
                })
            })
            .collect();
        for h in hs {
            recs.extend(h.join().unwrap_or_default());
        }
    });
    recs.sort();
    let mut keys = Vec::new();
    for (sel, rs) in recs {
        for r in rs {
            if !r.replace(' ', "").contains("p=") || wildcard.contains(&r) {
                continue;
            }
            let mut k = dkim_key(&r);
            k["selector"] = json!(sel);
            let bits = k["bits"].as_u64().unwrap_or(0);
            let shared_note = k["fingerprint"].as_str().and_then(|f| shared.get(f));
            if let Some(e) = k["err"].as_str() {
                findings.push(format!("DKIM `{sel}`: {e}."));
            } else if let Some(note) = shared_note {
                k["shared"] = json!(note);
                findings.push(format!(
                    "DKIM `{sel}`: shared 1024-bit provider key. {note}"
                ));
            } else if k["alg"] == "rsa" && bits < 1024 {
                findings.push(format!(
                    "DKIM `{sel}`: {bits}-bit RSA, factorable cheaply. Rotate to 2048 now."
                ));
            } else if k["alg"] == "rsa" && bits < 2048 {
                findings.push(format!(
                    "DKIM `{sel}`: {bits}-bit RSA. Rotate to 2048, or delete if unused."
                ));
            }
            keys.push(k);
        }
    }
    if keys.is_empty() && !mx.is_empty() {
        findings.push(format!(
            "no DKIM key under {} common selectors (custom selectors cannot be listed; check your provider).",
            SELECTORS.len()
        ));
    }
    Ok(json!({
        "domain": domain, "mx": mx, "spf": spf, "dmarc": dmarc,
        "dkim": keys, "dkim_wildcard": wildcard.first(), "findings": findings,
    }))
}

/// The domains of the connected mailboxes, freemail left out (Google's setup, not yours).
pub fn own_domains(db: &rusqlite::Connection) -> Result<Vec<String>> {
    let mut st =
        db.prepare("SELECT DISTINCT lower(email) FROM accounts WHERE email IS NOT NULL")?;
    let mut out: Vec<String> = st
        .query_map([], |r| r.get::<_, String>(0))?
        .filter_map(|e| e.ok())
        .filter_map(|e| e.split_once('@').map(|(_, d)| d.to_string()))
        .filter(|d| !FREEMAIL.contains(&d.as_str()))
        .collect();
    out.sort();
    out.dedup();
    Ok(out)
}

/// The domains of your `n` best-connected correspondents (people you wrote to).
pub fn contact_domains(db: &rusqlite::Connection, n: usize) -> Result<Vec<String>> {
    let mut st = db.prepare(
        "SELECT substr(e.dst, instr(e.dst, '@') + 1) AS d, sum(e.n) AS w
         FROM edges e JOIN own o ON o.email = e.src
         WHERE instr(e.dst, '@') > 0 GROUP BY d ORDER BY w DESC",
    )?;
    let own = own_domains(db)?;
    let out: Vec<String> = st
        .query_map([], |r| r.get::<_, String>(0))?
        .filter_map(|d| d.ok())
        .filter(|d| !FREEMAIL.contains(&d.as_str()) && !own.contains(d))
        .take(n)
        .collect();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_built_in_list_parses_and_junk_is_no_list() {
        let l = parse_list(BUNDLED).unwrap();
        assert_eq!(l.len(), 3);
        assert!(l.values().all(|a| !a.is_empty()));
        assert!(parse_list("{}").is_none());
        assert!(parse_list(r#"{"keys": {"not-a-hash": {"advice": "x"}}}"#).is_none());
        assert!(parse_list("<html>404</html>").is_none());
    }

    #[test]
    fn txt_answers_are_joined_and_tags_read() {
        assert_eq!(
            unquote(r#""v=DKIM1; k=rsa; " "p=AB\"C""#),
            r#"v=DKIM1; k=rsa; p=AB"C"#
        );
        let t = tags("v=DKIM1; k=rsa; p=MII BIj");
        assert_eq!(t["p"], "MIIBIj");
    }

    #[test]
    fn rsa_key_size_and_fingerprint_from_spki_and_pkcs1() {
        // A 1024-bit modulus with its top bit set, e = 65537, wrapped both ways.
        let mut n = vec![0xC0u8];
        n.extend(std::iter::repeat_n(0x11u8, 127));
        let int = |v: &[u8]| {
            let mut b = vec![0x02, 0x81, (v.len() + 1) as u8, 0x00];
            b.extend(v);
            b
        };
        let mut rsa = int(&n);
        rsa.extend([0x02, 0x03, 0x01, 0x00, 0x01]);
        let mut pkcs1 = vec![0x30, 0x81, rsa.len() as u8];
        pkcs1.extend(&rsa);
        let alg = [
            0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
            0x00,
        ];
        let mut bits = vec![0x03, 0x81, (pkcs1.len() + 1) as u8, 0x00];
        bits.extend(&pkcs1);
        let mut body = alg.to_vec();
        body.extend(&bits);
        let mut spki = vec![0x30, 0x81, body.len() as u8];
        spki.extend(&body);
        for der in [&spki, &pkcs1] {
            let p = base64::engine::general_purpose::STANDARD.encode(der);
            let k = dkim_key(&format!("v=DKIM1; k=rsa; p={p}"));
            assert_eq!(k["bits"], 1024, "{k}");
            assert_eq!(k["fingerprint"], hex(&Sha256::digest(&n)));
        }
        assert_eq!(dkim_key("v=DKIM1; p=")["revoked"], true);
        assert!(dkim_key("v=DKIM1; p=!!!").get("err").is_some());
    }
}
