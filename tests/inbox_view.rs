//! The inbox view, the plan it saves and what `keep` would hold, over an index filled by hand.
//! Its own process: the index, the plans and the config are found through the environment, so
//! every test points it at its own folder and holds the lock while it runs.

use std::sync::{Mutex, MutexGuard};

use solomail::inbox::{self, Item};
use solomail::parse::{Message, addresses};
use solomail::store::{Store, upsert};

const DAY: i64 = 86_400_000;

static ENV: Mutex<()> = Mutex::new(());

struct Box_ {
    s: Store,
    now: i64,
    _dir: tempfile::TempDir,
    _env: MutexGuard<'static, ()>,
}

/// One letter: who, subject, labels, age in days, and its headers when they were read.
struct Letter<'a>(
    &'a str,
    &'a str,
    &'a str,
    &'a [&'a str],
    i64,
    Option<&'a [(&'a str, &'a str)]>,
);

impl Box_ {
    fn new() -> Self {
        let env = ENV.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        // SAFETY: every test here reads and writes the environment under this lock.
        unsafe {
            std::env::set_var("SOLOMAIL_DB", dir.path().join("mail.db"));
            std::env::set_var("SOLOMAIL_ACCOUNTS", dir.path().join("accounts.toml"));
        }
        let s = Store::open(&dir.path().join("mail.db")).unwrap();
        s.db.execute(
            "INSERT INTO accounts(account, email) VALUES ('rs', 'me@corp.example')",
            [],
        )
        .unwrap();
        Self {
            s,
            now: chrono::Utc::now().timestamp_millis(),
            _dir: dir,
            _env: env,
        }
    }

    fn add(&mut self, l: Letter) {
        self.add_text(l, "Text.");
    }

    fn add_text(&mut self, l: Letter, body: &str) {
        let Letter(id, from, subject, labels, age, headers) = l;
        let m = Message {
            id: id.into(),
            thread_id: format!("t-{id}"),
            date_ms: self.now - age * DAY - 60_000,
            labels: labels.iter().map(|l| l.to_string()).collect(),
            from: addresses(from),
            to: addresses("me@corp.example"),
            subject: subject.into(),
            body: body.into(),
            list: headers.map(|h| {
                h.iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect()
            }),
            ..Default::default()
        };
        upsert(&self.s.db, "rs", &m).unwrap();
        solomail::graph::refresh(&mut self.s).unwrap();
    }

    /// The owner writes to them, which makes them a contact.
    fn wrote_to(&mut self, email: &str) {
        let m = Message {
            id: format!("to-{email}"),
            thread_id: format!("t-to-{email}"),
            date_ms: self.now - 9 * DAY,
            labels: vec!["SENT".into()],
            from: addresses("me@corp.example"),
            to: addresses(email),
            subject: "Hi".into(),
            body: "Text.".into(),
            ..Default::default()
        };
        upsert(&self.s.db, "rs", &m).unwrap();
        solomail::graph::refresh(&mut self.s).unwrap();
    }

    fn view(&self, days: i64) -> serde_json::Value {
        inbox::view(&self.s.db, days, self.now).unwrap()
    }
}

fn ids(items: &[Item]) -> Vec<&str> {
    let mut v: Vec<&str> = items.iter().map(|i| i.id.as_str()).collect();
    v.sort();
    v
}

/// The ids of a list of the view, sorted.
fn listed(list: &serde_json::Value) -> Vec<&str> {
    let list = list.as_array().unwrap().iter();
    let mut v: Vec<&str> = list.map(|i| i["id"].as_str().unwrap()).collect();
    v.sort();
    v
}

/// The ids the saved plan would archive, sorted.
fn picks() -> Vec<String> {
    let plan = std::fs::read_to_string(inbox::plan_path()).unwrap();
    let plan: serde_json::Value = serde_json::from_str(&plan).unwrap();
    let groups = plan["groups"].as_object().unwrap().values();
    let mut v: Vec<String> = groups
        .flat_map(|g| g["picks"].as_array().unwrap())
        .map(|p| p["id"].as_str().unwrap().to_string())
        .collect();
    v.sort();
    v
}

const PLAIN: Option<&[(&str, &str)]> = Some(&[]);

#[test]
fn a_person_who_writes_often_and_is_never_answered_is_not_a_newsletter() {
    let mut b = Box_::new();
    for i in 0..6 {
        let n = |p: &str| format!("{p}{i}");
        b.add(Letter(
            &n("landlord"),
            "Lena <lena@home.example>",
            "The boiler",
            &["INBOX", "UNREAD"],
            i,
            PLAIN,
        ));
        b.add(Letter(
            &n("boss"),
            "Boss <boss@corp.example>",
            "Plan",
            &["INBOX", "UNREAD"],
            i,
            None,
        ));
        b.add(Letter(
            &n("unread"),
            "Digest <digest@old.example>",
            "Weekly",
            &["INBOX", "UNREAD"],
            i,
            None,
        ));
        b.add(Letter(
            &n("list"),
            "Shop <deals@shop.example>",
            "Deals",
            &["INBOX", "UNREAD"],
            i,
            Some(&[("List-Unsubscribe", "<https://shop.example/u>")]),
        ));
    }
    let (bulk, _) = inbox::bulk_senders(&b.s.db).unwrap();
    let mut bulk: Vec<&str> = bulk.iter().map(String::as_str).collect();
    bulk.sort();
    assert_eq!(bulk, ["deals@shop.example", "digest@old.example"]);

    // a search says of each the same as the view
    for (email, waits) in [("lena@home.example", true), ("digest@old.example", false)] {
        let query = format!("from:{email}");
        let hits = solomail::search_at(&solomail::db_path(), &query, None, 9).unwrap();
        assert_eq!(hits.len(), 6, "{email}");
        for h in hits {
            assert_eq!(h["awaiting_reply"].is_object(), waits, "{h}");
        }
    }

    let (kept, gone) = inbox::keep_plan(&b.s.db, 12).unwrap();
    let mut people: Vec<String> = (0..6)
        .flat_map(|i| [format!("landlord{i}"), format!("boss{i}")])
        .collect();
    people.sort();
    assert_eq!(ids(&kept), people);
    for (it, group) in &gone {
        assert_eq!(*group, "unsubscribe", "{}", it.id);
        // bulk by volume alone: `keep` names this sender, it may be a person
        assert_eq!(it.headers_unread, it.id.starts_with("unread"), "{}", it.id);
    }
    assert_eq!(gone.len(), 12);
}

#[test]
fn an_alert_leaves_the_inbox_only_when_its_own_recovery_came() {
    let mut b = Box_::new();
    let sns = "AWS <no-reply@sns.amazonaws.com>";
    let am = "Alertmanager <am@alertmanager.ops.example>";
    let mon = "Monitor <alert@uptimerobot.com>";
    let app = "App <noreply@service.example>";
    for (id, from, subject, age) in [
        // still firing: another alarm's OK, another region's, or one from before says nothing
        (
            "open-api",
            sns,
            "ALARM: \"api-5xx\" in US East (N. Virginia)",
            2,
        ),
        ("ok-eu", sns, "OK: \"api-5xx\" in EU (Ireland)", 1),
        (
            "ok-queue",
            sns,
            "OK: \"queue-depth\" in US East (N. Virginia)",
            1,
        ),
        (
            "ok-before",
            sns,
            "OK: \"api-5xx\" in US East (N. Virginia)",
            3,
        ),
        ("open-fire", am, "[FIRING:1] HighErrorRate api", 2),
        // resolved, each family in its own words
        ("gone-disk", sns, "ALARM: \"disk\" in EU (Ireland)", 2),
        ("ok-disk", sns, "OK: \"disk\" in EU (Ireland)", 1),
        ("gone-fire", am, "[FIRING:3] LatencyHigh web", 2),
        ("ok-fire", am, "[RESOLVED] LatencyHigh web", 1),
        ("gone-shop", mon, "Monitor is DOWN: shop", 2),
        ("ok-shop", mon, "Monitor is UP: shop", 1),
        // what a bracket says besides the state and the counts is the alarm's name
        ("open-in-bracket", am, "[FIRING: api] Outage", 2),
        ("gone-in-bracket", am, "[FIRING: database] Outage", 3),
        ("ok-in-bracket", am, "[RESOLVED: database] Outage", 1),
        ("open-5xx", am, "[FIRING: 5xx] Errors", 2),
        ("ok-5xx", am, "[RESOLVED: 4xx] Errors", 1),
        ("gone-count", am, "[FIRING:2] Queue depth", 2),
        ("ok-count", am, "[RESOLVED:1] Queue depth", 1),
        ("gone-counts", am, "[FIRING:1, RESOLVED:2] Load web", 2),
        ("ok-counts", am, "[RESOLVED] Load web", 1),
        // no recovery mail exists: stays until archived by hand, whatever its age
        (
            "open-sign",
            app,
            "Unrecognised device signed in to your account",
            45,
        ),
        ("open-hook", app, "Your webhook endpoint is failing", 1),
        // "is up" with no alarm before it is not a recovery
        ("open-rate", app, "Health alert: error rate is up", 1),
    ] {
        b.add(Letter(id, from, subject, &["INBOX", "UNREAD"], age, PLAIN));
    }
    b.add(Letter(
        "person",
        "Ann <ann@corp.example>",
        "Plan",
        &["INBOX"],
        1,
        PLAIN,
    ));
    let open = [
        "open-5xx",
        "open-api",
        "open-fire",
        "open-hook",
        "open-in-bracket",
        "open-rate",
        "open-sign",
    ];

    let (kept, gone) = inbox::keep_plan(&b.s.db, 1).unwrap();
    let stay: Vec<&str> = ids(&kept);
    assert_eq!(stay, [&open[..], &["person"]].concat(), "outside the cap");
    assert!(gone.iter().all(|(_, g)| *g == "alerts"));

    let v = b.view(5);
    assert_eq!(listed(&v["open_alerts"]), open);
    let picks = picks();
    let mut resolved: Vec<&str> = gone.iter().map(|(i, _)| i.id.as_str()).collect();
    resolved.sort();
    assert_eq!(
        picks, resolved,
        "the plan archives what is resolved, no more"
    );
}

#[test]
fn a_state_word_in_a_monitors_own_name_is_not_its_state() {
    let mon = "Monitor <alert@uptimerobot.com>";
    let app = "App <noreply@service.example>";
    for (from, alarm, recovery) in [
        (mon, "Monitor is DOWN: shop", "Monitor is UP: shop"),
        (
            mon,
            "Monitor is DOWN: online-shop",
            "Monitor is UP: online-shop",
        ),
        (
            mon,
            "Monitor is DOWN: sign-up page",
            "Monitor is UP: sign-up page",
        ),
        (
            mon,
            "Monitor is DOWN: offline-worker",
            "Monitor is UP: offline-worker",
        ),
        (
            mon,
            "Monitor is DOWN: Offline Shop",
            "Monitor is UP: Offline Shop",
        ),
        (
            mon,
            "Monitor is DOWN: up.shop.example",
            "Monitor is UP: up.shop.example",
        ),
        (mon, "DOWN | Online Shop", "UP | Online Shop"),
        (mon, "Online Shop: Offline", "Online Shop: Online"),
        (
            mon,
            "Rate limiter is DOWN (load balancer)",
            "Rate limiter is UP (load balancer)",
        ),
        (
            app,
            "Your camera went offline",
            "Your camera is back online",
        ),
        (
            app,
            "Webhook failing: https://api.example.com/errors",
            "Webhook recovered: https://api.example.com/errors",
        ),
        (
            app,
            "Your webhook endpoint is failing",
            "Your webhook endpoint has recovered",
        ),
    ] {
        let mut b = Box_::new();
        b.add(Letter("alarm", from, alarm, &["INBOX"], 2, PLAIN));
        assert_eq!(listed(&b.view(5)["open_alerts"]), ["alarm"], "{alarm}");
        assert!(picks().is_empty(), "{alarm}");
        b.add(Letter("recovery", from, recovery, &["INBOX"], 1, PLAIN));
        let open = b.view(5)["open_alerts"].clone();
        assert!(listed(&open).is_empty(), "{recovery}: {open}");
        assert_eq!(picks(), ["alarm", "recovery"], "{recovery}");
    }
}

#[test]
fn an_alarm_that_only_looks_resolved_stays() {
    let mon = "Monitor <alert@uptimerobot.com>";
    let app = "App <noreply@service.example>";
    // oldest first, all of them still open
    for (from, subjects) in [
        // two monitors whose names differ by a state word
        (
            mon,
            &[
                "Monitor is DOWN: offline-shop",
                "Monitor is DOWN: online-shop",
            ][..],
        ),
        (mon, &["DOWN | Offline Shop", "DOWN | Online Shop"]),
        // here "up" is the bad state, and the last letter is the alarm that fires now
        (
            app,
            &[
                "Health alert: error rate is up",
                "Health alert: error rate is down",
                "Health alert: error rate is up",
            ],
        ),
        (
            app,
            &[
                "Health alert: latency of the api is down",
                "Health alert: latency of the api is up",
            ],
        ),
        // the recovery of another endpoint; its own says so by itself and is not listed
        (app, &["Webhook failing: https://a.example"]),
    ] {
        let mut b = Box_::new();
        let ids = ["0", "1", "2"];
        for (i, subject) in subjects.iter().enumerate() {
            let age = 5 - i as i64;
            b.add(Letter(ids[i], from, subject, &["INBOX"], age, PLAIN));
        }
        b.add(Letter(
            "other",
            app,
            "Webhook recovered: https://b.example",
            &["INBOX"],
            1,
            PLAIN,
        ));
        let v = b.view(9);
        // one line a subject: its newest letter, and how many there are
        let newest = (0..subjects.len()).filter(|&i| !subjects[i + 1..].contains(&subjects[i]));
        let newest: Vec<&str> = newest.map(|i| ids[i]).collect();
        assert_eq!(listed(&v["open_alerts"]), newest, "{subjects:?}");
        let open = v["open_alerts"].as_array().unwrap().iter();
        let letters: u64 = open.map(|a| a["messages"].as_u64().unwrap()).sum();
        assert_eq!(letters, subjects.len() as u64, "{subjects:?}");
        assert_eq!(picks(), ["other"], "{subjects:?}");
    }
}

#[test]
fn a_person_at_a_monitoring_vendor_waits_for_a_reply_and_is_no_alarm() {
    let mut b = Box_::new();
    b.wrote_to("ann@datadoghq.com");
    b.wrote_to("incidents@pagerduty.com");
    for (id, from, subject) in [
        (
            "contact",
            "Ann Lee <ann@datadoghq.com>",
            "Contract renewal, please answer",
        ),
        ("stranger", "Bo <bo@sentry.io>", "Can we talk on Monday?"),
        // the vendor's machines, whatever the subject and whoever wrote to them
        ("box", "PagerDuty <incidents@pagerduty.com>", "Checkout"),
        ("own-name", "Datadog <datadog@datadoghq.com>", "Checkout"),
        ("host", "AM <am@alertmanager.ops.example>", "Checkout"),
    ] {
        b.add(Letter(id, from, subject, &["INBOX"], 1, PLAIN));
    }
    let v = b.view(5);
    assert_eq!(listed(&v["awaiting_reply"]), ["contact", "stranger"]);
    assert_eq!(listed(&v["open_alerts"]), ["box", "host", "own-name"]);
    assert_eq!(listed(&v["important"]), ["box", "contact", "stranger"]);
    for it in v["important"].as_array().unwrap() {
        assert_eq!(it["alert"], it["id"] == "box", "{it}");
    }
    assert!(picks().is_empty(), "nothing of it is archived");
}

#[test]
fn a_bill_under_updates_does_not_make_its_sender_a_newsletter() {
    let mut b = Box_::new();
    let ids = ["0", "1", "2", "3", "4", "bill"];
    for (i, id) in ids.iter().enumerate() {
        let labels: &[&str] = if *id == "bill" {
            &["INBOX", "CATEGORY_UPDATES"]
        } else {
            &["INBOX"]
        };
        let from = "Accountant <acc@books.example>";
        b.add(Letter(id, from, "March", labels, i as i64, PLAIN));
        // the shop tab still says what its sender is
        let shop = ["s0", "s1", "s2", "s3", "s4", "s5"][i];
        let labels = &["INBOX", "CATEGORY_PROMOTIONS"];
        let from = "Shop <deals@shop.example>";
        b.add(Letter(shop, from, "Deals", labels, i as i64, PLAIN));
    }
    let v = b.view(9);
    assert_eq!(listed(&v["awaiting_reply"]), ids[..5]);
    let (kept, gone) = inbox::keep_plan(&b.s.db, 10).unwrap();
    assert_eq!(crate::ids(&kept), ids[..5]);
    for (it, group) in &gone {
        let expected = if it.id == "bill" {
            "notifications"
        } else {
            "unsubscribe"
        };
        assert_eq!(*group, expected, "{}", it.id);
    }
    assert_eq!(gone.len(), 7);
}

#[test]
fn a_letter_that_matters_is_listed_at_any_age() {
    let mut b = Box_::new();
    for (id, from, labels, age) in [
        (
            "client-new",
            "Client <client@acme.example>",
            &["INBOX"][..],
            1,
        ),
        (
            "client-10",
            "Client <client@acme.example>",
            &["INBOX"][..],
            10,
        ),
        (
            "client-60",
            "Client <client@acme.example>",
            &["INBOX"][..],
            60,
        ),
        // waits for no reply (a robot) and matters: starred, Gmail calls it important
        (
            "tax-10",
            "Tax office <noreply@tax.example>",
            &["INBOX", "STARRED", "IMPORTANT", "Label_1"][..],
            10,
        ),
        ("shop-10", "Shop <noreply@shop.example>", &["INBOX"][..], 10),
    ] {
        b.add(Letter(id, from, "Contract", labels, age, PLAIN));
    }
    std::fs::write(
        std::env::var("SOLOMAIL_ACCOUNTS").unwrap(),
        "[inbox]\nimportant = [\"Gov\"]\n",
    )
    .unwrap();
    b.s.put_labels("rs", &[("Label_1".into(), "Gov/Tax".into())])
        .unwrap();
    let v = b.view(3);
    let list = |v: &serde_json::Value| -> Vec<String> {
        let list = v.as_array().unwrap().iter();
        list.map(|i| i["id"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(
        list(&v["awaiting_reply"]),
        ["client-new", "client-10", "client-60"]
    );
    assert_eq!(list(&v["important"]), ["client-new"]);
    assert_eq!(v["important_older"]["messages"], 1);
    assert_eq!(list(&v["important_older"]["newest"]), ["tax-10"]);
}

#[test]
fn a_login_code_in_a_subject_is_masked_in_the_view_and_the_plan() {
    let mut b = Box_::new();
    let code = "Your verification code is 482915";
    b.add(Letter(
        "bank",
        "Bank <ann@bank.example>",
        code,
        &["INBOX"],
        0,
        PLAIN,
    ));
    b.add(Letter(
        "shop",
        "Shop <noreply@shop.example>",
        code,
        &["INBOX"],
        0,
        PLAIN,
    ));
    let v = b.view(3);
    assert_eq!(v["important"][0]["id"], "bank");
    let plan = std::fs::read_to_string(inbox::plan_path()).unwrap();
    assert!(plan.contains("\"shop\""), "{plan}");
    for shown in [v.to_string(), plan] {
        assert!(!shown.contains("482915"), "{shown}");
        assert!(shown.contains("Your verification code is ["), "{shown}");
    }
}

#[test]
fn a_subject_that_only_the_letter_shows_to_be_a_code_is_masked_too() {
    let mut b = Box_::new();
    // a person's mail is listed in the view, a robot's only in the plan
    for (n, from) in ["Ann <ann@bank.example>", "Shop <noreply@shop.example>"]
        .into_iter()
        .enumerate()
    {
        for (subject, body) in [
            ("482915", "Your code is 482915. The heron."),
            ("Order 5512345", "Your code is 123455. The crane."),
        ] {
            let id = format!("{n} {subject}");
            b.add_text(Letter(&id, from, subject, &["INBOX"], 0, PLAIN), body);
        }
    }
    let v = b.view(3);
    let plan = std::fs::read_to_string(inbox::plan_path()).unwrap();
    let plan: serde_json::Value = serde_json::from_str(&plan).unwrap();
    let picks = plan
        .pointer("/groups/notifications/picks")
        .unwrap_or_else(|| panic!("{plan}"));
    for listed in [&v["important"], picks] {
        let mut subjects: Vec<&str> = listed
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["subject"].as_str().unwrap())
            .collect();
        subjects.sort_unstable();
        assert_eq!(subjects, ["Order 5512345", "[redacted:login-code]"]);
    }
}

#[test]
fn a_plan_is_applied_by_the_id_of_the_view_that_showed_it() {
    let mut b = Box_::new();
    let shop = "Shop <noreply@shop.example>";
    for (id, age) in [
        ("new", 1),
        ("star", 1),
        ("gone", 1),
        ("mine", 1),
        ("ten", 10),
    ] {
        b.add(Letter(id, shop, "Deals", &["INBOX"], age, PLAIN));
    }
    let picks = |g: &serde_json::Value| -> Vec<String> {
        let picks = g["picks"].as_array().unwrap().iter();
        let mut v: Vec<String> = picks
            .map(|p| p["id"].as_str().unwrap().to_string())
            .collect();
        v.sort();
        v
    };
    let read = b.view(3);
    let id = read["plan"].as_str().unwrap();
    assert_eq!(
        picks(&inbox::planned("unsubscribe").unwrap().0),
        ["gone", "mine", "new", "star"]
    );

    // the same view asked for by an agent is the plan the owner has read
    let same = solomail::mcp::inbox(3).unwrap();
    assert_eq!(same["plan"], id);
    assert!(inbox::planned("unsubscribe").is_ok());

    // another one is not: a bare apply is refused, the id still finds what was read
    let other = solomail::mcp::inbox(30).unwrap();
    assert_ne!(other["plan"], id);
    let refused = inbox::planned("unsubscribe").unwrap_err().to_string();
    assert!(
        refused.contains("--plan") && refused.contains(other["plan"].as_str().unwrap()),
        "{refused}"
    );
    let plan = inbox::plan(Some(id)).unwrap();
    let (g, _) = inbox::plan_group(&b.s.db, &plan, "unsubscribe").unwrap();
    assert_eq!(picks(&g), ["gone", "mine", "new", "star"]);
    assert_eq!(g["dropped"], 0);

    // what came to matter since, or left the inbox, is not touched
    b.add(Letter(
        "star",
        shop,
        "Deals",
        &["INBOX", "STARRED"],
        1,
        PLAIN,
    ));
    b.add(Letter("gone", shop, "Deals", &["UNREAD"], 1, PLAIN));
    b.s.db
        .execute(
            "UPDATE messages SET thread_id = 't-mine', labels = ' SENT ' WHERE id = 'ten'",
            [],
        )
        .unwrap();
    let (g, _) = inbox::plan_group(&b.s.db, &plan, "unsubscribe").unwrap();
    assert_eq!((picks(&g), &g["dropped"]), (vec!["new".into()], &3.into()));

    assert!(inbox::plan(Some("../plan")).is_err());
    let left = std::fs::read_dir(inbox::plan_path().parent().unwrap()).unwrap();
    let left = left.map(|e| e.unwrap().file_name().into_string().unwrap());
    assert_eq!(left.filter(|n| n.ends_with(".tmp")).count(), 0);
}

#[test]
fn only_plans_solomail_wrote_are_cleaned_up() {
    let b = Box_::new();
    let dir = inbox::plan_path().parent().unwrap().to_path_buf();
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3 * 86_400);
    let names = ["plan-0123456789ab.json", "plan-2026.json", "plan-b.md"];
    for name in names {
        let f = std::fs::File::create(dir.join(name)).unwrap();
        f.set_modified(old).unwrap();
    }
    b.view(3);
    let left = names.map(|n| dir.join(n).exists());
    assert_eq!(left, [false, true, true], "{names:?}");
}
