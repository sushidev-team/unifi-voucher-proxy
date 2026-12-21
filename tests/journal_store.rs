//! Exercise journal storage through its public API and independent SQL connections.
use rusqlite::Connection;
use unifi_voucher_proxy::journal::{Entry, JournalConfig, JournalStore, Write};
use uuid::Uuid;
fn event() -> Entry {
    Entry {
        id: Uuid::new_v4(),
        site: "s1".into(),
        action: "observed".into(),
        at: "2026-11-13T00:00:00Z".into(),
        code: Some("PRIVATE-CODE".into()),
    }
}
#[test]
fn dedicated_private_storage_validates_schema_limits_and_preserves_identity() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.sqlite");
    assert_eq!(JournalConfig::default().max_entries, 100000);
    for max in [0, 1000001] {
        assert!(JournalStore::open(&path, max).is_err());
        assert!(JournalConfig {
            max_entries: max,
            ..Default::default()
        }
        .validate()
        .is_err());
    }
    assert!(JournalConfig {
        sqlite: Some(":memory:".into()),
        ..Default::default()
    }
    .validate()
    .is_err());
    assert!(JournalConfig {
        sqlite: Some(path.clone()),
        ..Default::default()
    }
    .validate()
    .is_ok());
    let mut db = JournalStore::open(&path, 2).unwrap();
    let uuid = db.profile_uuid("team").unwrap();
    assert_eq!(uuid, db.profile_uuid("team").unwrap());
    let first = event();
    assert_eq!(
        db.append("team", "controller", std::slice::from_ref(&first), true)
            .unwrap(),
        Write::Accepted
    );
    // A stricter retention policy still acknowledges the previously accepted event.
    assert_eq!(
        db.append("team", "controller", std::slice::from_ref(&first), false)
            .unwrap(),
        Write::Accepted
    );
    let mut changed = first.clone();
    changed.action = "revoked".into();
    assert_eq!(
        db.append("team", "controller", &[event(), changed], true)
            .unwrap(),
        Write::Conflict
    );
    assert_eq!(
        db.read("team", "controller", &["*".into()], 0).unwrap()["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        db.append("team", "controller", &[event(), event()], true)
            .unwrap(),
        Write::Full
    );
    assert!(db.read("team", "other", &["*".into()], 0).unwrap()["items"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(db.read("team", "controller", &[], 0).unwrap()["items"]
        .as_array()
        .unwrap()
        .is_empty());
    drop(db);
    assert_eq!(
        JournalStore::open(&path, 2)
            .unwrap()
            .profile_uuid("team")
            .unwrap(),
        uuid
    );
    let wrong = dir.path().join("wrong.sqlite");
    let sql = Connection::open(&wrong).unwrap();
    sql.execute_batch("CREATE TABLE unrelated(id INT)").unwrap();
    assert!(JournalStore::open(&wrong, 1).is_err());
    sql.execute_batch("PRAGMA application_id=1; PRAGMA user_version=2")
        .unwrap();
    assert!(JournalStore::open(&wrong, 1).is_err());
}
#[test]
fn pagination_scope_and_corruption_are_detected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let mut db = JournalStore::open(&path, 1000).unwrap();
    let rows: Vec<_> = (0..101).map(|_| event()).collect();
    db.append("p", "c", &rows, true).unwrap();
    let page = db.read("p", "c", &["s1".into()], 0).unwrap();
    assert_eq!(page["items"].as_array().unwrap().len(), 100);
    assert_eq!(
        db.read("p", "c", &["*".into()], page["cursor"].as_i64().unwrap())
            .unwrap()["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE voucher_journal SET payload=x'00' WHERE sequence=1",
            [],
        )
        .unwrap();
    assert!(db.read("p", "c", &["*".into()], 0).is_err());
    Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE voucher_journal SET payload='broken' WHERE sequence=1",
            [],
        )
        .unwrap();
    assert!(db.read("p", "c", &["*".into()], 0).is_err());
    assert!(db.append("p", "c", &[rows[0].clone()], true).is_err());
}
#[test]
fn storage_failures_are_returned_instead_of_false_acknowledgements() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let mut db = JournalStore::open(&path, 10).unwrap();
    Connection::open(&path)
        .unwrap()
        .execute_batch("DROP TABLE journal_profiles")
        .unwrap();
    assert!(db.profile_uuid("p").is_err());
    Connection::open(&path).unwrap().execute_batch("CREATE TABLE journal_profiles(profile_id TEXT PRIMARY KEY,uuid TEXT); CREATE TRIGGER remove_insert AFTER INSERT ON journal_profiles BEGIN DELETE FROM journal_profiles; END;").unwrap();
    assert!(db.profile_uuid("p").is_err());
    Connection::open(&path)
        .unwrap()
        .execute_batch("DROP TABLE voucher_journal")
        .unwrap();
    assert!(db.append("p", "c", &[event()], true).is_err());
}
