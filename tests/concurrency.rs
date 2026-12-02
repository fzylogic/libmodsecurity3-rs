//! Concurrent evaluation against state libmodsecurity shares between
//! transactions.
//!
//! Every test here passes on an unfixed build most of the time: a data race is
//! undefined behaviour, not a reliable crash. Run them under Helgrind to see
//! the races themselves:
//!
//! ```text
//! MODSEC_REQUIRE_VALGRIND=1 valgrind --tool=helgrind target/debug/deps/concurrency-<hash>
//! ```
//!
//! libmodsecurity keeps `ip`, `global`, `resource`, `session` and `user`
//! collections in one store per engine, shared by every transaction. Before
//! 3.0.13 that store locked its writers but not its readers (upstream PR
//! #3216), so two transactions on different threads — one `setvar`ing into a
//! collection while another resolves from it — race on the same hash map. The
//! crate serialises evaluation on those versions; this test drives exactly that
//! pattern hard enough to crash an unserialised build.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use modsecurity::{Error, ModSecurity, Rules, Transaction};

/// Thread and iteration counts. Under Valgrind everything runs on one core at
/// a fraction of the speed; the point there is the race detector, not
/// contention.
fn load(threads: usize, iterations: usize) -> (usize, usize) {
    if std::env::var_os("MODSEC_REQUIRE_VALGRIND").is_some() {
        (2, 50)
    } else {
        (threads, iterations)
    }
}

/// Every request initialises a per-client `ip` collection, increments a
/// counter in it, and reads it back three ways: a single key, the whole
/// collection, and a regular-expression key. Those are the three unlocked
/// `resolve*` paths in 3.0.12.
const COLLECTION_RULES: &str = r#"
SecRuleEngine On
SecAction "id:50001,phase:1,pass,nolog,initcol:ip=%{REMOTE_ADDR}"
SecAction "id:50002,phase:1,pass,nolog,setvar:ip.hits=+1,setvar:global.hits=+1"
SecRule IP:HITS "@gt 1000000" "id:50003,phase:1,deny,status:429"
SecRule IP "@rx ^never$" "id:50004,phase:1,deny,status:403"
SecRule IP:/^hi/ "@gt 1000000" "id:50005,phase:1,deny,status:403"
SecRule GLOBAL:HITS "@lt 0" "id:50006,phase:1,deny,status:403"
"#;

#[test]
fn shared_collections_survive_concurrent_transactions() {
    let ms = Arc::new(ModSecurity::new().expect("msc_init"));
    let mut rules = Rules::new().expect("rules set");
    rules.add_plain(COLLECTION_RULES).expect("rules parse");
    let rules = Arc::new(rules);

    let (threads, iterations) = load(8, 2_000);

    std::thread::scope(|scope| {
        for t in 0..threads {
            let ms = Arc::clone(&ms);
            let rules = Arc::clone(&rules);
            scope.spawn(move || {
                for n in 0..iterations {
                    // A fresh client address on most requests keeps inserting
                    // new keys, which is what rehashes the shared map under a
                    // concurrent reader.
                    let client = format!("10.{t}.{}.{}", (n / 250) % 250, n % 250);
                    let mut tx = Transaction::new(&ms, &rules).unwrap();
                    tx.process_connection(&client, 40_000, "192.0.2.1", 80)
                        .unwrap();
                    tx.process_uri("/", "GET", "1.1").unwrap();
                    assert!(
                        tx.process_request_headers().unwrap().is_none(),
                        "no rule should fire"
                    );
                    tx.process_logging().unwrap();
                }
            });
        }
    });
}

#[test]
fn evaluation_is_serialised_exactly_on_releases_that_need_it() {
    let ms = ModSecurity::new().expect("msc_init");
    let banner = ms.who_am_i();
    // "ModSecurity v3.0.12 (Linux)" -> [3, 0, 12]
    let version: Vec<u32> = banner
        .split_once(" v")
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .map(|v| v.split('.').filter_map(|p| p.parse().ok()).collect())
        .unwrap_or_default();
    let old = version.len() != 3 || version < vec![3, 0, 13];
    assert_eq!(ms.serialises_evaluation(), old, "linked against {banner}");
}

/// The log callback runs in the middle of rule evaluation, so it can count how
/// many transactions are evaluating at once. Where evaluation is serialised
/// that must never exceed one, however wide the window is held open.
#[test]
fn serialised_evaluation_admits_one_transaction_at_a_time() {
    let mut ms = ModSecurity::new().expect("msc_init");
    if !ms.serialises_evaluation() {
        eprintln!(
            "skipping: {} evaluates concurrently, so there is no lock to test",
            ms.who_am_i()
        );
        return;
    }

    let inside = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let calls = Arc::new(AtomicUsize::new(0));
    {
        let (inside, peak, calls) = (Arc::clone(&inside), Arc::clone(&peak), Arc::clone(&calls));
        ms.set_log_callback(move |_| {
            let now = inside.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(now, Ordering::SeqCst);
            calls.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(1));
            inside.fetch_sub(1, Ordering::SeqCst);
        });
    }

    let mut rules = Rules::new().expect("rules set");
    rules
        .add_plain(
            "SecRuleEngine On\n\
             SecAction \"id:51001,phase:1,pass,log,msg:'evaluating'\"",
        )
        .expect("rules parse");

    let (threads, iterations) = load(4, 25);
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                for _ in 0..iterations {
                    let mut tx = Transaction::new(&ms, &rules).unwrap();
                    tx.process_uri("/", "GET", "1.1").unwrap();
                    tx.process_request_headers().unwrap();
                    tx.process_logging().unwrap();
                }
            });
        }
    });

    assert!(
        calls.load(Ordering::SeqCst) > 0,
        "the log callback never ran"
    );
    assert_eq!(
        peak.load(Ordering::SeqCst),
        1,
        "transactions evaluated concurrently despite serialisation"
    );
}

/// The engine's version banner is filled in on first use, and its connector
/// string is read, by every transaction that writes a JSON audit log. Before
/// the fix the first of those writes raced with `who_am_i` and with
/// `set_connector_info` on any other handle.
#[test]
fn audit_logging_races_nothing_on_the_engine() {
    let log = std::env::temp_dir().join(format!(
        "libmodsecurity3-rs-audit-{}.json",
        std::process::id()
    ));
    let mut rules = Rules::new().expect("rules set");
    rules
        .add_plain(&format!(
            "SecRuleEngine On\n\
             SecAuditEngine On\n\
             SecAuditLogType Serial\n\
             SecAuditLogFormat JSON\n\
             SecAuditLogParts ABHZ\n\
             SecAuditLog {}\n",
            log.display()
        ))
        .expect("rules parse");
    let rules = Arc::new(rules);

    // Other tests in this binary create transactions on their own threads, so
    // the connector string may already be fixed by the time this runs; every
    // write below accepts either outcome.
    fn set_or_locked(ms: &mut ModSecurity, connector: &str) {
        match ms.set_connector_info(connector) {
            Ok(()) | Err(Error::ConnectorInfoLocked) => {}
            Err(other) => panic!("unexpected {other:?}"),
        }
    }
    const CONNECTOR: &str = "libmodsecurity3-rs-concurrency/0.1";

    let (threads, iterations) = load(4, 500);
    std::thread::scope(|scope| {
        for _ in 0..threads {
            let rules = Arc::clone(&rules);
            scope.spawn(move || {
                let ms = ModSecurity::new().unwrap();
                for _ in 0..iterations {
                    let mut tx = Transaction::new(&ms, &rules).unwrap();
                    tx.process_uri("/", "GET", "1.1").unwrap();
                    tx.process_request_headers().unwrap();
                    tx.process_logging().unwrap();
                }
            });
        }
        // Meanwhile, other handles read the banner and try to rewrite the
        // connector string.
        for _ in 0..2 {
            scope.spawn(move || {
                let mut ms = ModSecurity::new().unwrap();
                for n in 0..iterations {
                    assert!(ms.who_am_i().contains("ModSecurity"));
                    let _ = format!("{ms:?}");
                    set_or_locked(&mut ms, &format!("other/{n}"));
                    set_or_locked(&mut ms, CONNECTOR);
                }
            });
        }
    });

    let written = std::fs::read_to_string(&log).unwrap_or_default();
    let _ = std::fs::remove_file(&log);
    assert!(
        written.contains("ModSecurity v3"),
        "the audit log names the engine"
    );
}
