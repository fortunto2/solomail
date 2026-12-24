//! act.rs: the journal, undo, and what a failure in the middle leaves behind, against
//! mailboxes in memory.

use std::sync::{Arc, Mutex};

use super::*;

/// Every account's mailbox: letter -> where it is (INBOX, Trash, "" for archived), the letters
/// whose calls fail, those it refuses, and what was asked.
#[derive(Default)]
struct Mail {
    at: BTreeMap<String, String>,
    broken: HashSet<String>,
    refuses: HashSet<String>,
    /// Moved, and then the call fails: the index could not follow.
    half: HashSet<String>,
    calls: Vec<String>,
}

#[derive(Clone, Default)]
struct Boxes(Arc<Mutex<Mail>>);

impl Boxes {
    fn at(&self, id: &str) -> String {
        self.0.lock().unwrap().at[id].clone()
    }
    fn break_(&self, id: &str) {
        self.0.lock().unwrap().broken.insert(id.into());
    }
    fn mend(&self) {
        self.0.lock().unwrap().broken.clear();
    }
    /// Purged: the mailbox has never heard of it.
    fn purge(&self, id: &str) {
        self.0.lock().unwrap().at.remove(id);
    }
    /// Move one letter; false when it is gone.
    fn put(&self, id: &str, to: &str) -> Result<bool> {
        let mut m = self.0.lock().unwrap();
        m.calls.push(format!("{id} to {to:?}"));
        if m.broken.contains(id) {
            bail!("no connection");
        }
        if m.refuses.contains(id) {
            return Err(refused(anyhow::anyhow!("read-only token")));
        }
        let there = m.at.get_mut(id).map(|at| *at = to.into()).is_some();
        if m.half.contains(id) {
            return Err(partly(
                anyhow::anyhow!("database is locked"),
                vec![id.into()],
            ));
        }
        Ok(there)
    }
}

impl GmailWrite for Boxes {
    fn modify(&self, ids: &[String], add: &[&str], _: &[&str]) -> Result<Vec<String>> {
        let mut changed = Vec::new();
        for id in ids {
            match self.put(id, add.first().unwrap_or(&"")) {
                Ok(true) => changed.push(id.clone()),
                Ok(false) => {}
                Err(e) => return Err(partly(e, changed)),
            }
        }
        Ok(changed)
    }
    fn trash(&self, id: &str) -> Result<bool> {
        self.put(id, "Trash")
    }
    fn untrash(&self, id: &str, to: Option<&str>) -> Result<Option<String>> {
        let to = to.unwrap_or("INBOX");
        Ok(self.put(id, to)?.then(|| to.to_string()))
    }
    fn headers(&self, _: &str, _: &[&str]) -> Result<Vec<(String, String)>> {
        Ok(vec![])
    }
}

/// An index and the mailboxes behind it, with these letters (`account/id`) in their inboxes.
struct Desk {
    dir: tempfile::TempDir,
    store: Store,
    mail: Boxes,
    picks: Vec<Pick>,
}

impl Desk {
    fn new(letters: &[&str]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("mail.db")).unwrap();
        let mail = Boxes::default();
        let mut picks = Vec::new();
        for (account, id) in letters.iter().map(|l| l.split_once('/').unwrap()) {
            let m = crate::parse::Message {
                id: id.into(),
                thread_id: id.into(),
                labels: vec!["INBOX".into()],
                ..Default::default()
            };
            store::upsert(&store.db, account, &m).unwrap();
            mail.0.lock().unwrap().at.insert(id.into(), "INBOX".into());
            picks.push(Pick::from_hit(&json!({"account": account, "id": id})));
        }
        Self {
            dir,
            store,
            mail,
            picks,
        }
    }

    fn log(&self) -> PathBuf {
        self.dir.path().join("actions.jsonl")
    }

    /// One command: a journal of its own.
    fn run(&mut self, action: Action, picks: std::ops::Range<usize>) -> Applied {
        let mail = self.mail.clone();
        let api = move |_: &str| -> Result<Box<dyn GmailWrite>> { Ok(Box::new(mail.clone())) };
        let journal = Journal::at(self.log());
        apply(&journal, &mut self.store, &self.picks[picks], action, &api)
    }

    fn undo(&mut self) -> Vec<Undone> {
        let mail = self.mail.clone();
        let api = move |_: &str| -> Result<Box<dyn GmailWrite>> { Ok(Box::new(mail.clone())) };
        let journal = Journal::at(self.log());
        let run = journal.last_run(None).unwrap();
        undo(&journal, &mut self.store, &run, &api)
    }
}

#[test]
fn a_trash_that_broke_off_is_undone_as_far_as_it_got() {
    let mut d = Desk::new(&["rs/old", "rs/a", "rs/b", "rs/c", "rs/d"]);
    d.run(Action::Archive, 0..1).whole().unwrap();
    d.mail.break_("c");
    let done = d.run(Action::Trash, 1..5);
    assert_eq!(done.changed, 2);
    assert!(done.whole().unwrap_err().to_string().contains("rs: "));

    d.mail.mend();
    let undone = d.undo();
    assert_eq!(undone[0].change.action, Action::Trash);
    assert_eq!(undone[0].back, ["a", "b"]);
    let left: Vec<&String> = undone[0].change.unrecorded.iter().collect();
    assert_eq!(left, ["c", "d"]);
    assert_eq!(
        (d.mail.at("a"), d.mail.at("b")),
        ("INBOX".into(), "INBOX".into())
    );
    assert_eq!(d.mail.at("old"), "", "the archive before it is not touched");
    let calls = &d.mail.0.lock().unwrap().calls;
    assert_eq!(calls.last().unwrap(), "b to \"INBOX\"");
}

#[test]
fn an_entry_that_names_no_letters_is_damaged_and_not_passed_over() {
    let mut d = Desk::new(&["rs/old"]);
    d.run(Action::Archive, 0..1).whole().unwrap();
    let whole = std::fs::read_to_string(d.log()).unwrap();
    for lost in [
        json!({"action": "trash", "account": "rs", "run": "r2"}),
        json!({"action": "trash", "account": "rs", "run": "r2", "ids": [null]}),
        json!({"action": "trash", "account": "rs", "run": "r2", "ids": null, "missing": []}),
    ] {
        std::fs::write(d.log(), &whole).unwrap();
        let journal = Journal::at(d.log());
        journal.log(&lost).unwrap();
        let e = journal.last_run(None).unwrap_err().to_string();
        assert!(e.contains("line 3") && e.contains("damaged"), "{e}");
    }
}

#[test]
fn a_letter_trashed_before_the_index_failed_can_be_undone() {
    let mut d = Desk::new(&["rs/a", "rs/b"]);
    d.mail.0.lock().unwrap().half.insert("a".into());
    let done = d.run(Action::Trash, 0..2);
    assert_eq!((done.changed, done.failed.len()), (1, 1));
    d.mail.0.lock().unwrap().half.clear();
    assert_eq!(d.undo()[0].back, ["a"]);
    assert_eq!(d.mail.at("a"), "INBOX");
}

#[test]
fn one_undo_reverses_a_run_in_every_account() {
    let mut d = Desk::new(&["l2f/a", "rs/b", "sd/c"]);
    d.run(Action::Trash, 0..3).whole().unwrap();
    assert_eq!(d.undo().len(), 3);
    for id in ["a", "b", "c"] {
        assert_eq!(d.mail.at(id), "INBOX");
    }
    assert!(Journal::at(d.log()).last_run(None).unwrap().is_empty());
}

#[test]
fn an_undo_closes_only_what_it_restored_and_names_the_rest() {
    let mut d = Desk::new(&["rs/a", "rs/b", "rs/c"]);
    d.run(Action::Trash, 0..3).whole().unwrap();
    d.mail.purge("b");
    d.mail.break_("a");
    let u = d.undo().remove(0);
    assert_eq!((u.back, u.missing), (vec!["c".into()], vec!["b".into()]));
    assert!(u.failed.unwrap().to_string().contains('a'));

    // Only the one that failed is tried again.
    d.mail.mend();
    let u = d.undo().remove(0);
    assert_eq!((u.back, u.missing), (vec!["a".to_string()], vec![]));
    assert!(u.failed.is_none());
    assert!(Journal::at(d.log()).last_run(None).unwrap().is_empty());
}

#[test]
fn an_archive_counts_logs_and_undoes_only_what_moved() {
    let mut d = Desk::new(&["rs/a", "rs/gone", "rs/b", "rs/c", "rs/d"]);
    d.mail.purge("gone");
    let done = d.run(Action::Archive, 0..3);
    assert_eq!((done.changed, &done.missing[..]), (2, &["gone".into()][..]));
    let labels = |d: &Desk, id: &str| raw_labels(&d.store.db, "rs", id).unwrap().unwrap();
    assert_eq!(labels(&d, "gone"), ["INBOX"], "not moved, not relabeled");

    // One letter deleted since does not keep the other out of the inbox.
    d.mail.purge("a");
    let u = d.undo().remove(0);
    assert_eq!((u.back, u.missing), (vec!["b".into()], vec!["a".into()]));
    assert!(labels(&d, "a").is_empty() && labels(&d, "b") == ["INBOX"]);

    // Broken off after the first letter: that one is on record, the other is not.
    d.mail.break_("d");
    let done = d.run(Action::Archive, 3..5);
    assert!(done.changed == 1 && done.failed.len() == 1);
    d.mail.mend();
    let u = d.undo().remove(0);
    assert_eq!(u.back, ["c"]);
    assert!(u.change.unrecorded.contains("d") && u.change.unrecorded.len() == 1);
}

#[test]
fn undo_puts_only_what_was_in_the_inbox_into_it() {
    let mut d = Desk::new(&["rs/inbox", "rs/archived"]);
    let put_away = |d: &mut Desk| {
        relabel_local(&d.store.db, "rs", "archived", &[], &["INBOX"]).unwrap();
        d.mail.put("archived", "").unwrap();
    };
    put_away(&mut d);
    assert_eq!(d.run(Action::Archive, 0..2).whole().unwrap(), 1);
    assert_eq!(d.undo()[0].back, ["inbox"]);
    assert_eq!(
        (d.mail.at("inbox"), d.mail.at("archived")),
        ("INBOX".into(), "".into())
    );

    assert_eq!(d.run(Action::Trash, 0..2).whole().unwrap(), 2);
    assert_eq!(d.undo()[0].back, ["inbox", "archived"]);
    assert_eq!(
        (d.mail.at("inbox"), d.mail.at("archived")),
        ("INBOX".into(), "".into())
    );
}

#[test]
fn a_run_cut_off_before_any_change_is_not_passed_over_for_an_older_one() {
    let mut d = Desk::new(&["rs/old", "rs/a"]);
    d.run(Action::Archive, 0..1).whole().unwrap();
    let cut = Journal::at(d.log());
    cut.change(Action::Trash, "rs", json!({"intended": ["a"]}))
        .unwrap();
    let u = d.undo().remove(0);
    assert_eq!(u.change.action, Action::Trash);
    assert!(u.back.is_empty() && u.change.unrecorded.contains("a"));
    assert_eq!(
        (d.mail.at("old"), d.mail.at("a")),
        ("".into(), "INBOX".into())
    );
    // Said once; the next undo is the archive's.
    assert_eq!(d.undo()[0].back, ["old"]);
}

#[test]
fn a_change_the_mailbox_refused_leaves_undo_to_the_one_before() {
    let mut d = Desk::new(&["rs/old", "rs/a", "rs/b", "rs/c"]);
    d.run(Action::Trash, 0..1).whole().unwrap();
    d.mail.0.lock().unwrap().refuses.insert("b".into());
    // Nothing changed, and that is known.
    for action in [Action::Archive, Action::Trash] {
        let done = d.run(action, 2..4);
        assert_eq!((done.changed, done.failed.len()), (0, 1));
        assert_eq!(Journal::at(d.log()).last_run(None).unwrap()[0].ids, ["old"]);
    }
    // Refused half-way: the letter before is undone, and nothing is said to be unknown.
    for action in [Action::Archive, Action::Trash] {
        assert_eq!(d.run(action, 1..4).changed, 1);
        let u = d.undo().remove(0);
        assert_eq!((u.change.action, u.back), (action, vec!["a".to_string()]));
        assert!(u.change.unrecorded.is_empty());
    }
    assert_eq!(d.undo()[0].back, ["old"]);
}

#[test]
fn entries_from_before_run_ids_are_undone_one_at_a_time() {
    let mut d = Desk::new(&["rs/a", "sd/b", "sd/c"]);
    let old = [
        r#"{"at":"1","action":"archive","account":"rs","ids":["a"]}"#,
        r#"{"at":"2","action":"archive","account":"sd","ids":["b"]}"#,
        r#"{"at":"3","action":"trash","account":"sd","ids":["c"]}"#,
        r#"{"at":"4","action":"undo","undoes":"3","account":"sd","ids":["c"]}"#,
    ];
    std::fs::write(d.log(), old.join("\n") + "\n").unwrap();
    let u = d.undo();
    assert_eq!((u.len(), &u[0].back), (1, &vec!["b".to_string()]));
    assert_eq!(d.undo()[0].back, ["a"]);
    assert!(d.undo().is_empty());
}

#[test]
fn a_damaged_line_stops_undo_only_when_it_is_the_newest() {
    let mut d = Desk::new(&["rs/a"]);
    std::fs::write(d.log(), "{\"at\":\"1\",\"act\n").unwrap();
    d.run(Action::Archive, 0..1).whole().unwrap();
    let journal = Journal::at(d.log());
    assert_eq!(journal.last_run(None).unwrap()[0].ids, ["a"]);
    let text = std::fs::read_to_string(d.log()).unwrap();
    let lines = text.lines().count() + 1;
    std::fs::write(d.log(), text + "{\"at\":\"9\",\"act\n").unwrap();
    let e = journal.last_run(None).unwrap_err().to_string();
    assert!(e.contains(&format!("line {lines} ")), "{e}");
}

#[test]
fn an_entry_after_a_torn_line_can_be_read() {
    let mut d = Desk::new(&["rs/a"]);
    std::fs::write(d.log(), r#"{"at":"1","act"#).unwrap();
    d.run(Action::Archive, 0..1).whole().unwrap();
    let journal = Journal::at(d.log());
    let (entries, damaged) = journal.entries().unwrap();
    assert_eq!((entries.len(), damaged), (2, vec![1]));
    assert_eq!(entries[0].1["intended"], json!(["a"]));
    assert_eq!(d.undo()[0].back, ["a"]);
    let text = std::fs::read_to_string(d.log()).unwrap();
    assert!(!text.contains("\n\n"), "a line of its own only when needed");
}

#[test]
fn entries_of_many_writers_never_mix() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("actions.jsonl");
    let ids: Vec<String> = (0..500).map(|i| format!("18f0{i:012x}")).collect();
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                let journal = Journal::at(path.clone());
                for _ in 0..10 {
                    let e = json!({"action": "trash", "ids": ids});
                    journal.log(&e).unwrap();
                }
            });
        }
    });
    let (entries, damaged) = Journal::at(path).entries().unwrap();
    assert_eq!((entries.len(), damaged), (80, vec![]));
}
