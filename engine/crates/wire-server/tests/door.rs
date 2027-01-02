//! The web app signs the tokens (lib/wire/token.ts) and the server opens them. This one was signed by the app's own code:
//! if either side changes what a token says, a test fails here or in test/unit/wire/token.test.ts.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use serde_json::Value;
use wire_server::gate::Gate;

#[test]
fn a_token_of_the_web_app_opens_the_door() {
    let f: Value = serde_json::from_str(include_str!("fixtures/app-token.json")).unwrap();
    let (keys, token) = (f["keys"].to_string(), f["token"].as_str().unwrap().as_bytes());
    let now = f["now"].as_u64().unwrap();
    let door = Gate::new(&keys, "https://ledgerchat.org").unwrap();
    let account = door.account(token, now + 599).unwrap();
    assert!(account
        .0
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
        .starts_with(f["account"].as_str().unwrap()));
    // Ten minutes, and one more for clocks that do not agree.
    assert!(door.account(token, now + 661).is_none());
    // Another issuer, such as a test copy of the app, does not open this door.
    assert!(Gate::new(&keys, "https://staging.ledgerchat.org").unwrap().account(token, now).is_none());
}

/// Nobody ends up in the clear, or in front of a database that is not ours, by forgetting something.
#[test]
fn the_way_to_the_database_is_closed_unless_it_is_said() {
    use wire_server::pg::Database;
    let at = |mode: &str| format!("postgres://wire:x@db.example/wire{mode}");
    let new = |url: &str, authority| Database::new(url, authority).is_ok();
    assert!(!new(&at(""), None));
    assert!(!new(&at("?sslmode=prefer"), None));
    assert!(!new(&at("?sslmode=require"), None));
    assert!(new(&at("?sslmode=disable"), None));
    for bad in ["", "hello", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"] {
        assert!(!new(&at("?sslmode=require"), Some(bad)), "{bad}");
    }
    let good = include_str!("fixtures/authority.crt");
    // An address that says nothing, as the ones of fly.io, is encrypted all the same. One that says no is a mistake.
    for mode in ["", "?sslmode=prefer", "?sslmode=require"] {
        assert!(new(&at(mode), Some(good)), "{mode}");
    }
    assert!(!new(&at("?sslmode=disable"), Some(good)));
    // Through a pooler the notices between servers are lost, and nothing would say so.
    assert!(!new("postgres://wire:x@pgbouncer.abc.flympg.net/wire", Some(good)));
    for pooler in ["pgbouncer.railway.internal", "PgBouncer.railway.internal", "pgbouncer-2.railway.internal"] {
        assert!(!new(&format!("postgres://wire:x@{pooler}/wire?sslmode=disable"), None), "{pooler}");
    }
    assert!(new("postgres://wire:x@wire-postgres.railway.internal/wire?sslmode=disable", None));
    assert!(new("postgres://wire:x@direct.abc.flympg.net/wire", Some(good)));
}
