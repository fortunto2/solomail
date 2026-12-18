//! `solomail auth`: is mail from your own domains (and, on request, your
//! correspondents' domains) hard to forge? The same lookups a receiving server
//! makes, over public DNS (DNS-over-HTTPS): SPF, DMARC, and the DKIM keys under
//! common selectors, with their sizes.
//!
//! The method is the one of the DKIM census (SuperDuperAI, December 2026,
//! `mail-auth-check`): a key under 1024 bits can be factored for about a hundred
//! dollars of cloud time; 1024-bit RSA has been below RFC 8301's floor since
//! 2018; keys that one provider publishes for many customers are listed in
//! `~/.solo/mail/shared-keys.json` (sha256 of the RSA modulus → what to do),
//! when that file is there.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Result, bail};
use base64::Engine;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Common DKIM selectors: a selector cannot be listed, only guessed. The same 71 as the web
/// checker (superduperai.co/tools/email-check) and mail-auth-check 1.2.2.
pub const SELECTORS: &[&str] = &[
    "20161025",
    "20210112",
    "20230601",
    "a1",
    "amazonses",
    "api",
    "brevo1",
    "brevo2",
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
    "intercom",
    "k1",
    "k2",
    "k3",
    "key1",
    "key2",
    "kl",
    "kl2",
    "krs",
    "litesrv",
    "m1",
    "mail",
    "mail1",
    "mail2",
    "mailjet",
    "mailo",
    "mailru",
    "mandrill",
    "ml",
    "mta",
    "mte1",
    "mte2",
    "mx",
    "mxvault",
    "pic",
    "pm",
    "protonmail",
    "protonmail2",
    "protonmail3",
    "resend",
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
    "zmail",
    "zoho",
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

/// The three provider keys each published by over 20,000 domains (DKIM census, 4 Dec 2026):
/// sha256 of the RSA modulus → what to do. Providers only, never a customer domain.
const SHARED: &[(&str, &str)] = &[
    (
        "250a14c258c3d807cf52f88deeb866259205097bd7b52a1612a9e1a76038514f",
        "Mailchimp/Mandrill's old `mandrill` record, copied into 27,153 domains. Mandrill's current setup is `mte1`/`mte2` (2048-bit): if your mail headers still show `s=mandrill`, add those in Mandrill first, then delete this record.",
    ),
    (
        "413bf06adbef1c63b77d939fbde81feb08bbc0de826f9547c7118f72131d5f55",
        "Mailchimp's `k1` key, shared by 23,851 domains through a CNAME. Only Mailchimp can rotate it.",
    ),
    (
        "3d0ad0e10f84d375fdc3887ff5dfa72a53fdc436f2dbd866544646f78c9a6f1f",
        "Brevo's `mail` record, copied into 20,848 domains. Re-authenticate the domain in Brevo, or delete it if unused.",
    ),
];

/// sha256 of a modulus → what to do about that shared key: the census's three, plus any in
/// `shared-keys.json` next to the database (which wins on the same fingerprint).
pub fn shared_keys() -> HashMap<String, String> {
    let mut m: HashMap<String, String> = SHARED
        .iter()
        .map(|(f, n)| (f.to_string(), n.to_string()))
        .collect();
    let path = crate::db_path().with_file_name("shared-keys.json");
    if let Some(extra) = std::fs::read_to_string(path)
        .ok()
        .and_then(|t| serde_json::from_str::<HashMap<String, String>>(&t).ok())
    {
        m.extend(extra);
    }
    m
}

/// DNS-querying SPF terms a receiver evaluates (RFC 7208 4.6.4: over 10 is a permerror and SPF
/// fails for every mail). include/redirect are followed; a macro include counts once; terms after
/// `all` are never evaluated (4.6.2) and redirect= is ignored when `all` is present (6.1).
/// None when a nested record cannot be read, so a guess is never reported as a count.
/// The key behind `selector._domainkey.domain`: {"alg","bits","fingerprint"}, {"revoked"}, or
/// {"err"}; None when DNS could not be asked.
pub fn key_at(domain: &str, selector: &str) -> Option<Value> {
    let recs = dns(&agent(), &format!("{selector}._domainkey.{domain}"), 16)?;
    Some(match recs.first() {
        Some(r) => dkim_key(r),
        None => json!({"err": "no record"}),
    })
}

/// The smallest RSA key a signature may use before it is called forgeable: `[auth] min_bits`
/// in the accounts file, 1024 by default (RFC 8301's floor; raise it to 2048 when ready).
pub fn min_bits() -> usize {
    std::fs::read_to_string(crate::config_path())
        .ok()
        .and_then(|raw| toml::from_str::<toml::Value>(&raw).ok())
        .and_then(|v| v.get("auth")?.get("min_bits")?.as_integer())
        .map_or(1024, |n| n as usize)
}

/// Why a DKIM key does not protect the mail it signed, or None when it does.
pub fn weak_key(
    key: &Value,
    at: &str,
    min: usize,
    shared: &HashMap<String, String>,
) -> Option<String> {
    if let Some(note) = key["fingerprint"].as_str().and_then(|f| shared.get(f)) {
        return Some(format!(
            "signed with a DKIM key shared across domains ({at}): {note}"
        ));
    }
    let bits = key["bits"].as_u64()? as usize;
    (key["alg"] == "rsa" && bits < min).then(|| {
        format!("signed with a {bits}-bit DKIM key ({at}): a signature this weak can be forged")
    })
}

pub fn spf_lookups(
    record: &str,
    txt: &dyn Fn(&str) -> Option<Vec<String>>,
    seen: &mut Vec<String>,
    depth: u32,
) -> Option<u32> {
    let mut terms: Vec<String> = record
        .split_whitespace()
        .skip(1)
        .map(|t| t.trim_start_matches(['+', '-', '~', '?']).to_lowercase())
        .collect();
    if let Some(i) = terms.iter().position(|t| t == "all") {
        terms.truncate(i);
        terms.retain(|t| !t.starts_with("redirect="));
    }
    let mut n = 0u32;
    for t in terms {
        let target = t
            .strip_prefix("include:")
            .or_else(|| t.strip_prefix("redirect="));
        if let Some(target) = target {
            n += 1;
            if n > 10 || depth > 10 || target.contains('%') || seen.iter().any(|x| x == target) {
                continue;
            }
            seen.push(target.to_string());
            let sub: Vec<String> = txt(target)?
                .into_iter()
                .filter(|r| r.to_lowercase().starts_with("v=spf1"))
                .collect();
            if sub.len() != 1 {
                return None;
            }
            n += spf_lookups(&sub[0], txt, seen, depth + 1)?;
        } else {
            let head = t.split([':', '/']).next().unwrap_or("");
            if ["a", "mx", "ptr", "exists"].contains(&head) {
                n += 1;
            }
        }
    }
    Some(n)
}

/// Check one domain: the census's rules, in its words.
/// `s=` of every DKIM-Signature signed for `domain` (`d=`) in a mail's raw headers: the selector a
/// provider really signs with, which no common list holds (SES, for one, uses random tokens).
pub fn selectors_from_headers(text: &str, domain: &str) -> Vec<String> {
    let unfolded = text
        .replace("\r\n", "\n")
        .replace("\n ", " ")
        .replace("\n\t", " ");
    let mut out: Vec<String> = Vec::new();
    for line in unfolded.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("dkim-signature") {
            continue;
        }
        let t = tags(value);
        let (Some(d), Some(sel)) = (t.get("d"), t.get("s")) else {
            continue;
        };
        if d.eq_ignore_ascii_case(domain) && !sel.is_empty() && !out.contains(sel) {
            out.push(sel.clone());
        }
    }
    out
}

/// `check` with extra selectors tried after the common ones (from `--selectors` or `--headers`).
pub fn check(domain: &str, shared: &HashMap<String, String>, extra: &[String]) -> Result<Value> {
    let selectors: Vec<String> = SELECTORS
        .iter()
        .map(|s| s.to_string())
        .chain(extra.iter().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
        .fold(Vec::new(), |mut v, s| {
            if !v.contains(&s) {
                v.push(s);
            }
            v
        });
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
        // Resend (and SES set up the same way) put SPF on send.<domain>, the return path.
        let on_send = !mx.is_empty()
            && dns(&a, &format!("send.{domain}"), 16)
                .unwrap_or_default()
                .iter()
                .any(|r| r.to_lowercase().starts_with("v=spf1"));
        findings.push(if on_send {
            format!("no SPF record on {domain} itself. `send.{domain}` has one: that covers mail sent through Resend or Amazon SES, which use it as the return path. Add SPF on {domain} for any other server that sends as it (your mailbox provider), or `v=spf1 -all` if none does.")
        } else if mx.is_empty() {
            "no SPF record: add `v=spf1 -all` if the domain sends no mail.".into()
        } else {
            "no SPF record.".into()
        });
    } else if spf[0].trim_end().ends_with("+all") {
        findings.push("SPF ends in +all: anyone may send as this domain.".into());
    } else if spf_lookups(spf[0], &|n: &str| dns(&a, n, 16), &mut Vec::new(), 0).unwrap_or(0) > 10 {
        findings.push("SPF needs more than 10 DNS lookups. Receivers stop at 10 and SPF then fails for all your mail. Remove include: entries for services you no longer use, or replace some with their ip4: ranges.".into());
    } else {
        let low = format!(" {} ", spf[0].to_lowercase());
        let has_all = [" all ", " -all ", " ~all ", " +all ", " ?all "]
            .iter()
            .any(|x| low.contains(x));
        if low.contains(" ?all ") {
            findings.push("SPF ends in ?all (neutral): it says nothing about servers it does not list. End it with ~all or -all.".into());
        } else if !has_all && !low.contains(" redirect=") {
            findings.push("SPF has no `all` at the end, so mail from servers it does not list gets a neutral result. End it with ~all or -all.".into());
        }
        if low
            .split_whitespace()
            .any(|t| t.trim_start_matches(['+', '-', '~', '?']).split(':').next() == Some("ptr"))
        {
            findings.push("SPF uses ptr, which RFC 7208 says not to use: it is slow and receivers may skip it. List the servers with ip4: or include:.".into());
        }
    }
    let dmarcs: Vec<String> = dns(&a, &format!("_dmarc.{domain}"), 16)
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.to_lowercase().starts_with("v=dmarc1"))
        .collect();
    let dmarc: Option<String> = dmarcs.first().cloned();
    findings.extend(dmarc_findings(&dmarcs, !mx.is_empty()));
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
                    while let Some(sel) = selectors.get(next.fetch_add(1, Ordering::Relaxed)) {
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
            selectors.len()
        ));
    }
    Ok(json!({
        "domain": domain, "mx": mx, "spf": spf, "dmarc": dmarc,
        "dkim": keys, "dkim_wildcard": wildcard.first(), "findings": findings,
    }))
}

/// What the DMARC record(s) of a domain need, in the web checker's order and words.
pub fn dmarc_findings(dmarcs: &[String], takes_mail: bool) -> Vec<String> {
    let mut f = Vec::new();
    let Some(d) = dmarcs.first() else {
        f.push(if takes_mail {
            "no DMARC record: start with `v=DMARC1; p=none; rua=mailto:...`, read the reports, then move to quarantine and reject.".into()
        } else {
            "no DMARC record: a domain that sends no mail can publish `v=DMARC1; p=reject` right away.".into()
        });
        return f;
    };
    if dmarcs.len() > 1 {
        f.push(format!(
            "{} DMARC records: with more than one, receivers apply none of them. Keep one.",
            dmarcs.len()
        ));
        return f;
    }
    let t = tags(d);
    let p = t.get("p").map(|x| x.to_lowercase()).unwrap_or_default();
    let pct: i64 = t.get("pct").and_then(|x| x.parse().ok()).unwrap_or(100);
    if !["none", "quarantine", "reject"].contains(&p.as_str()) {
        f.push("DMARC has no valid p= policy, so receivers treat the record as p=none or ignore it. Add p=quarantine or p=reject.".into());
    }
    if !t.contains_key("rua") && takes_mail {
        f.push("DMARC has no rua= address: nobody receives the reports that show who sends as this domain.".into());
    }
    if p == "none" {
        f.push("DMARC is p=none: receivers report forged mail but still deliver it. Once the reports show only your own senders passing, move to quarantine, then reject.".into());
    } else if !p.is_empty() && (0..100).contains(&pct) {
        f.push(format!(
            "DMARC has pct={pct}: the policy covers only {pct}% of failing mail. Raise it to 100."
        ));
    }
    f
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
    fn dmarc_none_and_pct_are_findings_like_the_web_checker() {
        let one = |r: &str| dmarc_findings(&[r.to_string()], true);
        assert!(one("v=DMARC1; p=none; rua=mailto:a@b")[0].starts_with("DMARC is p=none"));
        assert!(one("v=DMARC1; p=reject; rua=mailto:a@b").is_empty());
        assert!(one("v=DMARC1; p=quarantine; pct=50; rua=mailto:a@b")[0].contains("pct=50"));
        assert_eq!(one("v=DMARC1; p=reject").len(), 1);
        assert!(dmarc_findings(&[], false)[0].contains("p=reject` right away"));
        assert!(
            dmarc_findings(
                &["v=DMARC1; p=none".into(), "v=DMARC1; p=reject".into()],
                true
            )[0]
            .starts_with("2 DMARC records")
        );
    }

    #[test]
    fn spf_lookups_follow_includes_and_stop_at_all() {
        let z = |n: &str| -> Option<Vec<String>> {
            Some(match n {
                "i0.test" => vec!["v=spf1 include:j0.test -all".into()],
                "i1.test" => vec!["v=spf1 include:j1.test -all".into()],
                "j0.test" | "j1.test" => vec!["v=spf1 ip4:192.0.2.0/24 -all".into()],
                _ => vec![],
            })
        };
        let c = |r: &str| spf_lookups(r, &z, &mut Vec::new(), 0);
        assert_eq!(c("v=spf1 include:i0.test mx a -all"), Some(4));
        assert_eq!(c("v=spf1 include:i0.test ~all include:i1.test"), Some(2));
        assert_eq!(c("v=spf1 redirect=i1.test include:i0.test -all"), Some(2));
        assert_eq!(c("v=spf1 mx redirect=i1.test"), Some(3));
        assert_eq!(c("v=spf1 include:missing.test -all"), None);
        assert_eq!(c("v=spf1 include:%{d}.spf.test -all"), Some(1));
    }

    #[test]
    fn selectors_come_from_dkim_signatures_of_that_domain_only() {
        let raw = "Received: x\r\nDKIM-Signature: v=1; a=rsa-sha256; d=reply.example.com;\r\n\ts=7i37qaqlvf; h=from\r\nDKIM-Signature: v=1; d=amazonses.com; s=ug7nbtf\r\ndkim-signature: d=Reply.Example.com; s=7i37qaqlvf\r\nDKIM-Signature: d=reply.example.com; s=second\r\nSubject: hi\r\n";
        assert_eq!(
            selectors_from_headers(raw, "reply.example.com"),
            vec!["7i37qaqlvf".to_string(), "second".to_string()]
        );
        assert!(selectors_from_headers(raw, "example.com").is_empty());
    }

    #[test]
    fn the_census_shared_keys_are_built_in() {
        assert_eq!(SELECTORS.len(), 71);
        assert!(SHARED.iter().any(|(_, n)| n.contains("27,153")));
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
