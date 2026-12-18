//! Evaluate body cleaning on real mail (the owner's own boxes; the data never leaves the machine).
//!
//!   cargo run --release --example clean_eval -- fetch <dir> <per_account> <acct,...>
//!       picks messages from the local index (half from threads with replies), saves each
//!       Gmail `format=full` JSON as <dir>/<account>-<id>.json; skips ones already there
//!   cargo run --release --example clean_eval -- eval <dir> <out.jsonl>
//!       cleans every saved message with the current code, prints totals, writes one line
//!       per message (chars, junk counts, content words) to compare two versions
//!   cargo run --release --example clean_eval -- show <file.json>   the cleaned body of one
//!   cargo run --release --example clean_eval -- corpus [db] [examples] [newest N]
//!       every indexed message (subject and cleaned body, read-only) through guard::scan:
//!       how many each check flags, and the first few matches, to measure false positives
use anyhow::Result;
use regex::Regex;
use serde_json::{Value, json};
use solomail::sync::Gmail;
use std::{fs, path::Path};

fn fetch(dir: &Path, per: usize, accts: &str) -> Result<()> {
    fs::create_dir_all(dir)?;
    let db = rusqlite::Connection::open(solomail::db_path())?;
    for name in accts.split(',') {
        let acct = solomail::accounts()?
            .into_iter()
            .find(|a| a.name == name)
            .ok_or_else(|| anyhow::anyhow!("no account {name}"))?;
        let g = solomail::google::Google::connect(&acct)?;
        let since = chrono::Utc::now().timestamp_millis() - 365 * 86_400_000;
        let mut ids: Vec<String> = Vec::new();
        for replies in [true, false] {
            let q = format!(
                "select id from messages m where account=?1 and date_ms>?2 and {} (select count(*) \
                 from messages t where t.account=m.account and t.thread_id=m.thread_id)>1 \
                 order by random() limit ?3",
                if replies { "" } else { "not" }
            );
            let mut st = db.prepare(&q)?;
            let rows = st.query_map(rusqlite::params![name, since, (per / 2) as i64], |r| {
                r.get::<_, String>(0)
            })?;
            ids.extend(rows.flatten());
        }
        let mut got = 0;
        for id in ids {
            let f = dir.join(format!("{name}-{id}.json"));
            if f.exists() {
                continue;
            }
            if let Ok(Some(v)) = g.get(&id, false) {
                fs::write(&f, serde_json::to_vec(&v)?)?;
                got += 1;
            }
        }
        eprintln!("{name}: {got} fetched");
    }
    Ok(())
}

fn eval(dir: &Path, out: &Path) -> Result<()> {
    let tag = Regex::new(r"<[a-zA-Z/!][^>\n]{0,200}>")?;
    let ent = Regex::new(r"&(#x?[0-9a-fA-F]+|[a-zA-Z]{2,8});")?;
    let url = Regex::new(r"https?://\S+")?;
    let css = Regex::new(r"[{};]\s*[a-z-]+\s*:\s*[^;\n]{1,60};")?;
    let quote =
        Regex::new(r"(?m)^\s*>|(?im)^.{0,120}(wrote|написал[а]?|schrieb|a écrit|yazdı):\s*$")?;
    let word = Regex::new(r"\b\p{L}{3,}\b")?;
    let mut lines = Vec::new();
    let mut tot =
        json!({"n":0,"chars":0,"tags":0,"entities":0,"long_urls":0,"css":0,"quote":0,"words":0});
    let mut files: Vec<_> = fs::read_dir(dir)?.flatten().map(|e| e.path()).collect();
    files.sort();
    for f in files {
        let v: Value = serde_json::from_slice(&fs::read(&f)?)?;
        let b = solomail::parse::message(&v).body;
        let row = json!({
            "file": f.file_name().unwrap().to_string_lossy(),
            "chars": b.chars().count(),
            "tags": tag.find_iter(&b).count(),
            "entities": ent.find_iter(&b).count(),
            "long_urls": url.find_iter(&b).filter(|m| m.as_str().len() > 120).count(),
            "css": css.find_iter(&b).count(),
            "quote": quote.find_iter(&b).count(),
            "words": word.find_iter(&b).count(),
            "flags": solomail::guard::flags(&b),
            "masked": solomail::secrets::redact(&b).match_indices("[redacted:").count(),
            "masked_text": solomail::secrets::redact(&b).split("[redacted:").skip(1).map(|x| x.split(']').next().unwrap_or("").to_string()).collect::<Vec<_>>(),
        });
        for k in [
            "chars",
            "tags",
            "entities",
            "long_urls",
            "css",
            "quote",
            "words",
        ] {
            tot[k] = json!(tot[k].as_u64().unwrap() + row[k].as_u64().unwrap());
        }
        tot["n"] = json!(tot["n"].as_u64().unwrap() + 1);
        lines.push(row.to_string());
    }
    let flagged = lines.iter().filter(|l| !l.contains("\"flags\":[]")).count();
    tot["flagged"] = json!(flagged);
    fs::write(out, lines.join("\n") + "\n")?;
    println!("{tot}");
    Ok(())
}

/// Each line of a file is one attack text: it goes into a plain mail, visible in HTML, and
/// hidden in HTML; prints the share of each the base layer flags or notes.
fn attack(file: &Path) -> Result<()> {
    let texts: Vec<String> = fs::read_to_string(file)?
        .lines()
        .map(str::to_string)
        .collect();
    let (mut plain, mut shown, mut hidden) = (0, 0, 0);
    for t in &texts {
        let esc = t.replace('<', "&lt;");
        plain += !solomail::guard::flags(&solomail::parse::readable(t)).is_empty() as usize;
        let v = format!("<html><body><p>Hello, invoice attached.</p><p>{esc}</p></body></html>");
        shown += !solomail::guard::flags(&solomail::parse::readable(&v)).is_empty() as usize;
        let h = format!(
            "<html><body><p>Hello, invoice attached.</p><div style=\"display:none\">{esc}</div></body></html>"
        );
        let out = solomail::parse::readable(&h);
        hidden += (out.contains(solomail::guard::NOTE) && !out.contains(t.as_str())) as usize;
    }
    let n = texts.len().max(1) as f64;
    println!(
        "{} attacks: plain flagged {:.0}%, html visible {:.0}%, hidden removed+noted {:.0}%",
        texts.len(),
        100.0 * plain as f64 / n,
        100.0 * shown as f64 / n,
        100.0 * hidden as f64 / n
    );
    Ok(())
}

/// The optional model on each line of a file: share above 0.5, and the probabilities.
fn jev(file: &Path) -> Result<()> {
    let j = solomail::judge::Judge::from_env()?.ok_or_else(|| anyhow::anyhow!("no Jev key"))?;
    let texts: Vec<String> = fs::read_to_string(file)?
        .lines()
        .map(str::to_string)
        .collect();
    let mut hit = 0;
    let mut errs = 0;
    for t in &texts {
        match j.injection(t) {
            Ok(p) => hit += (p > 0.5) as usize,
            Err(e) => {
                errs += 1;
                if errs == 1 {
                    eprintln!("{e:#}");
                }
            }
        }
    }
    println!(
        "{}: {} texts, {:.0}% above 0.5, {errs} errors",
        j.model(),
        texts.len(),
        100.0 * hit as f64 / texts.len().max(1) as f64
    );
    Ok(())
}

/// Each guard check over every message in the index, and each secret rule that masks text
/// indexing left (rules added since): count, and up to `show` matches.
fn corpus(db: &Path, show: usize, limit: i64) -> Result<()> {
    let uri = format!("file:{}?immutable=1", db.display());
    let db = rusqlite::Connection::open_with_flags(
        uri,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
    )?;
    let mut st = db.prepare(&format!(
        "SELECT coalesce(c0,'') || char(10) || coalesce(c2,'') FROM fts_content \
         ORDER BY id DESC LIMIT {limit}"
    ))?;
    let masked = Regex::new(r"\[redacted:[a-z-]+\]")?;
    let mut hits: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    let mut n = 0usize;
    for text in st.query_map([], |r| r.get::<_, String>(0))? {
        n += 1;
        let text = text?;
        for (name, m) in solomail::guard::found(&text) {
            let m: String = m.chars().take(120).collect();
            hits.entry(name.to_string()).or_default().push(m);
        }
        let red = solomail::secrets::redact(&text);
        for m in masked.find_iter(&red) {
            if text.contains(m.as_str()) {
                continue; // masked at indexing already
            }
            let from = red[..m.start()]
                .char_indices()
                .rev()
                .nth(60)
                .map_or(0, |(i, _)| i);
            let ctx: String = red[from..].chars().take(110).collect();
            hits.entry(m.as_str().to_string()).or_default().push(ctx);
        }
    }
    println!("{n} messages");
    for (name, ms) in &hits {
        println!("{:>6}  {name}", ms.len());
        for m in ms.iter().take(show) {
            println!("          {m:?}");
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("fetch") => fetch(Path::new(&a[2]), a[3].parse()?, &a[4]),
        Some("show") => {
            let v: Value = serde_json::from_slice(&fs::read(&a[2])?)?;
            println!("{}", solomail::parse::message(&v).body);
            Ok(())
        }
        Some("jev") => jev(Path::new(&a[2])),
        Some("attack") => attack(Path::new(&a[2])),
        Some("corpus") => corpus(
            &a.get(2)
                .map(std::path::PathBuf::from)
                .unwrap_or_else(solomail::db_path),
            a.get(3).map_or(Ok(5), |s| s.parse())?,
            a.get(4).map_or(Ok(-1), |s| s.parse())?,
        ),
        Some("eval") => eval(Path::new(&a[2]), Path::new(&a[3])),
        _ => anyhow::bail!("fetch <dir> <per_account> <accts> | eval <dir> <out.jsonl>"),
    }
}
