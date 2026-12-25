//! A build of before, for the tests that need one (`OLD_BIN`, `OLDER_BIN`, `LAST_BIN`,
//! `RC1_BIN`): this file as
//! `dev/tests/tests/old_client.rs` of that version, built there (`cargo test --no-run -p oy-tests --test old_client`).
//! In v0.4.0 without the lines marked 080, elsewhere without those marked 040; v0.4.0's tests need `serde_json` too.
//! It opens the state in `STATE` (or the database `DB`), does what the file says, and saves it.
use oy_client::demo::Demo;
use oy_client::{Response, Transport};
use std::io::Read;
use std::sync::Arc;

type Client = oy_client::Client<Demo>;

/// The app and build it says it is (`APP`), and after how many requests its line is cut (`CUT`; empty: never).
fn app() -> String {
    std::env::var("APP").unwrap_or("demo/cli/1".into())
}
static ASKED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

struct Http(String, reqwest::blocking::Client);

impl Transport for Http {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let cut = std::env::var("CUT").ok().and_then(|n| n.parse::<usize>().ok());
        if cut.is_some_and(|n| ASKED.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= n) {
            return Err("cut off".into());
        }
        let mut request = self.1.request(method.parse().unwrap(), format!("{}{path}", self.0)).body(body.to_vec());
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let response = request.header(oyip::net::api::HEADER_APP, app()).send().map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        response.take(64 << 20).read_to_end(&mut body).map_err(|e| e.to_string())?;
        Ok(Response { status, body })
    }
}

/// A database of the new build (`DB`) opened as this version's app does: the names of the friends it shows, before it
/// asked the hub anything and after it read the storage there, saved in the database again. `WRITES`: adds one too.
/// `LOOK`: only opened, the hub not asked.
fn read_database(db: &str) {
    let (url, zk): (String, Vec<u8>) =
        serde_json::from_slice(&std::fs::read(std::env::var("STATE").unwrap()).unwrap()).unwrap();
    let http = || Arc::new(Http(url.clone(), reqwest::blocking::Client::new()));
    let pq = oy_hub::ohttp::pq_key_config(oy_hub::config::TEST_OHTTP_PQ_KEY_ID, &oy_hub::config::TEST_OHTTP_PQ_KEY);
    let line = Arc::new(oy_client::ohttp::Ohttp::new(http(), http(), vec![pq]));
    let db = Arc::new(oy_client::statedb::StateDb::open_fresh(db, [9; 32], Arc::new(|_| {})).unwrap());
    let mut client = Client::open_backed(line, db, [9; 32]).unwrap(); // 080
    let mut client = open_older(line, db); // 040
    client.set_zk_params(&zk).unwrap();
    let scope = oy_client::vault::VaultScope::new("test.example", app().split('/').next().unwrap()).unwrap(); // 080
    client.set_vault_scope(scope); // 080
    let names = |c: &Client| -> Vec<(String, String)> {
        c.friends().into_iter().map(|f| (f.user, f.name.unwrap_or_default())).collect()
    };
    let there = names(&client);
    if std::env::var("LOOK").is_ok() {
        std::fs::write(std::env::var("STATE").unwrap(), serde_json::to_vec(&(&there, &there)).unwrap()).unwrap();
        return;
    }
    client.sync(0).unwrap();
    client.acknowledge_only(|_| true);
    if let Ok(friend) = std::env::var("WRITES") {
        client.set_friend(&friend, Some("Of before".into()), None).unwrap();
    }
    let _ = client.write_storage();
    let read = names(&client);
    std::fs::write(std::env::var("STATE").unwrap(), serde_json::to_vec(&(there, read)).unwrap()).unwrap();
}

fn open_older(line: Arc<dyn Transport>, db: Arc<oy_client::statedb::StateDb>) -> Client { // 040
    use oy_client::statedb::{DbStore, Loaded}; // 040
    let Loaded::Newer { word, state, records } = db.load::<Demo>(None, &[9; 32]).unwrap() else { panic!("none") }; // 040
    let (mut client, _) = Client::from_snapshot(line, *state, records, false).unwrap(); // 040
    client.keep_in(Arc::new(DbStore::new(db, Some(word), None)), [9; 32]); // 040
    client // 040
} // 040

/// The state in the database `DB`, as an app has it: opened, used and saved there. What is cut off fails and stays as // 080
/// it was saved until then. // 080
fn in_database(db: &str) { // 080
    let (url, zk, what, ()): (String, Vec<u8>, String, ()) = // 080
        serde_json::from_slice(&std::fs::read(std::env::var("STATE").unwrap()).unwrap()).unwrap(); // 080
    let http = || Arc::new(Http(url.clone(), reqwest::blocking::Client::new())); // 080
    let pq = oy_hub::ohttp::pq_key_config(oy_hub::config::TEST_OHTTP_PQ_KEY_ID, &oy_hub::config::TEST_OHTTP_PQ_KEY); // 080
    let line = Arc::new(oy_client::ohttp::Ohttp::new(http(), http(), vec![pq])); // 080
    let db = Arc::new(oy_client::statedb::StateDb::open_fresh(db, [9; 32], Arc::new(|_| {})).unwrap()); // 080
    let mut client = Client::open_backed(line, db, [9; 32]).unwrap(); // 080
    client.set_zk_params(&zk).unwrap(); // 080
    client.set_vault_scope(oy_client::vault::VaultScope::new("test.example", app().split('/').next().unwrap()).unwrap()); // 080
    let words: Vec<&str> = what.split(' ').collect(); // 080
    match words[0] { // 080
        "enforce" => client.set_vault_enforced(true).unwrap(), // 080
        "rekey" => drop(client.rekey_vault()), // 080
        "friend" => client.set_friend(words[1], Some(words[2].into()), None).unwrap(), // 080
        _ => {} // 080
    } // 080
    let went = client.vault_sync().and_then(|()| client.sync(0).map(|_| ())); // 080
    client.acknowledge_only(|_| true); // 080
    let _ = went.and_then(|()| client.write_storage()).and_then(|()| client.vault_sync()); // 080
} // 080

#[test]
fn open_and_save() {
    if let Ok(db) = std::env::var("READ") {
        return read_database(&db);
    }
    if let Ok(db) = std::env::var("DB") { // 080
        return in_database(&db); // 080
    } // 080
    let file = std::env::var("STATE").unwrap();
    let (url, zk, what, saved): (String, Vec<u8>, String, oy_client::Saved<Demo>) =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let http = || Arc::new(Http(url.clone(), reqwest::blocking::Client::new()));
    let pq = oy_hub::ohttp::pq_key_config(oy_hub::config::TEST_OHTTP_PQ_KEY_ID, &oy_hub::config::TEST_OHTTP_PQ_KEY);
    let line = Arc::new(oy_client::ohttp::Ohttp::new(http(), http(), vec![pq]));
    let mut client = Client::restore(line, &saved).unwrap();
    client.set_zk_params(&zk).unwrap();
    client.set_vault_scope(oy_client::vault::VaultScope::new("test.example", app().split('/').next().unwrap()).unwrap()); // 080
    let mut secret: Option<[u8; 32]> = None;
    match what.split(' ').next().unwrap() {
        "" => {}
        "name" => client.set_device_name("OLD").unwrap(),
        "sync" => client.vault_sync().unwrap(),
        // What is read stays in the state, for the test to see.
        "online" => client.sync(0).and_then(|_| client.after_sync()).map(drop).unwrap(),
        "passkey" => drop(client.add_passkey_door(&[200 + what[8..].parse::<u8>().unwrap(); 32], &[], "").unwrap()), // 080
        "passkey" => client.set_passkey_door(&[200 + what[8..].parse::<u8>().unwrap(); 32]).unwrap(), // 040
        "renew" => secret = Some(client.renew_keychain_door().unwrap()),
        "remove" => client.remove_device(what[7..].parse().unwrap()).unwrap(),
        other => panic!("{other}"),
    }
    std::fs::write(&file, serde_json::to_vec(&(client.saved(), secret)).unwrap()).unwrap();
}
