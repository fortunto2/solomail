//! Evaluate body cleaning on real mail (the owner's own boxes; the data never leaves the machine).
//!
//!   cargo run --release --example clean_eval -- fetch <dir> <per_account> <acct,...>
//!       picks messages from the local index (half from threads with replies), saves each
//!       Gmail `format=full` JSON as <dir>/<account>-<id>.json; skips ones already there
//!   cargo run --release --example clean_eval -- eval <dir> <out.jsonl>
//!       cleans every saved message with the current code, prints totals, writes one line
//!       per message (chars, junk counts, content words) to compare two versions
//!   cargo run --release --example clean_eval -- show <file.json>   the cleaned body of one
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
    fs::write(out, lines.join("\n") + "\n")?;
    println!("{tot}");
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
        Some("eval") => eval(Path::new(&a[2]), Path::new(&a[3])),
        _ => anyhow::bail!("fetch <dir> <per_account> <accts> | eval <dir> <out.jsonl>"),
    }
}
