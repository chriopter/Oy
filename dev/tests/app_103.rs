//! Yo 1.0.3 (Oy v0.4.0) as its app uses the client, for `vault.rs::a_phone_back_on_the_store_version` (`APP_103`): this
//! file as `dev/tests/tests/app_103.rs` of v0.4.0, built there with `serde_json` added (`cargo test --no-run -p oy-tests
//! --test app_103`). It opens the database `DB` (or signs in into it), does the steps `STATE` names one by one, and
//! writes back into `STATE` what it shows then and what it asked of the hub.
use oy_client::demo::Demo;
use oy_client::statedb::{DbStore, Loaded, StateDb};
use oy_client::{Event, Push, Response, Transport};
use oyip::seal::backup::{parse_recovery_key, Door};
use std::io::Read;
use std::sync::Arc;

type Client = oy_client::Client<Demo>;
const KEY: [u8; 32] = [9; 32];

struct Http(String, reqwest::blocking::Client);

impl Transport for Http {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let mut request = self.1.request(method.parse().unwrap(), format!("{}{path}", self.0)).body(body.to_vec());
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let request = request.header(oyip::net::api::HEADER_APP, std::env::var("APP").unwrap());
        let response = request.send().map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        response.take(64 << 20).read_to_end(&mut body).map_err(|e| e.to_string())?;
        Ok(Response { status, body })
    }
}

/// Each request inside OHTTP counted, by method and path: how many, bytes out, bytes in.
struct Counted(Arc<dyn Transport>, std::sync::Mutex<std::collections::BTreeMap<String, [usize; 3]>>);

impl Transport for Counted {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let answer = self.0.request(method, path, headers, body)?;
        let kind: Vec<&str> = path.split('?').next().unwrap().split('/').take(3).collect();
        let mut all = self.1.lock().unwrap();
        for kind in [format!("{method} {}", kind.join("/")), "all".to_owned()] {
            let sum = all.entry(kind).or_default();
            *sum = [sum[0] + 1, sum[1] + body.len(), sum[2] + answer.body.len()];
        }
        Ok(answer)
    }

    fn authenticated(&self) -> bool {
        self.0.authenticated()
    }
}

fn secret(hex: &str) -> [u8; 32] {
    let bytes: Vec<u8> = (0..32).map(|n| u8::from_str_radix(&hex[2 * n..2 * n + 2], 16).unwrap()).collect();
    bytes.try_into().unwrap()
}

fn sign_in(line: Arc<dyn Transport>, db: Arc<StateDb>, name: &str, key: [u8; 32]) -> Client {
    let store = Arc::new(DbStore::new(db, None, None));
    Client::register_username_saved(line, store, KEY, name, Some(key), None, None, Push::none(), None).unwrap()
}

/// One turn of the inbox, as at a push or while the app is open.
fn sync(client: &mut Client, got: &mut Vec<String>) -> oy_client::Result<()> {
    for event in client.sync(0)? {
        match event {
            Event::Message { content: Demo::Text(text), .. } => got.push(text),
            Event::Sent { content: Demo::Text(text), .. } => got.push(format!("sent {text}")),
            _ => {}
        }
    }
    client.acknowledge_only(|_| true);
    client.after_sync()
}

/// What the app does at a start: `vaultStep` (Account.swift of 1.0.3; its failure is nobody's), the inbox, the storage.
fn start(client: &mut Client, got: &mut Vec<String>) -> oy_client::Result<()> {
    if client.has_vault() {
        let _ = client.migrate_to_vault(None);
        let _ = client.vault_sync();
    }
    for _ in 0..3 {
        sync(client, got)?;
    }
    client.write_storage()
}

#[test]
fn app_103() {
    let Ok(file) = std::env::var("STATE") else { return };
    let (url, zk, name, steps): (String, Vec<u8>, String, Vec<Vec<String>>) =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let http = || Arc::new(Http(url.clone(), reqwest::blocking::Client::new()));
    let pq = oy_hub::ohttp::pq_key_config(oy_hub::config::TEST_OHTTP_PQ_KEY_ID, &oy_hub::config::TEST_OHTTP_PQ_KEY);
    let ohttp: Arc<dyn Transport> = Arc::new(oy_client::ohttp::Ohttp::new(http(), http(), vec![pq]));
    let counted = Arc::new(Counted(ohttp, Default::default()));
    let line: Arc<dyn Transport> = counted.clone();
    let db = Arc::new(StateDb::open_fresh(std::env::var("DB").unwrap(), KEY, Arc::new(|_| {})).unwrap());
    let mut failed: Vec<String> = Vec::new();
    let mut client = match steps[0][0].as_str() {
        // The iCloud Keychain's item of before: the account key.
        "keychain" => sign_in(line, db, &name, secret(&steps[0][1])),
        // The backup of before, by the recovery key's locator.
        "recovery" => {
            let code = parse_recovery_key(&steps[0][1]).unwrap();
            let opened = Client::open_backup(line.as_ref(), None, &Door::Code(&code), &[]).unwrap().expect("a backup");
            sign_in(line, db, &name, secret(std::str::from_utf8(&opened.plain).unwrap()))
        }
        _ => {
            let Loaded::Newer { word, state, records } = db.load::<Demo>(None, &KEY).unwrap() else { panic!("none") };
            let (mut client, _) = Client::from_snapshot(line, *state, records, false).unwrap();
            client.keep_in(Arc::new(DbStore::new(db, Some(word), None)), KEY);
            client
        }
    };
    client.set_zk_params(&zk).unwrap();
    let mut got = Vec::new();
    for step in &steps {
        let done = match step[0].as_str() {
            "keychain" | "recovery" | "start" => start(&mut client, &mut got),
            "open" => Ok(()),
            "sync" => sync(&mut client, &mut got),
            // As the app does on a change: a failure of the write is the banner on its screen.
            "friend" => client.set_friend(&step[1], Some(step[2].clone()), None).and_then(|()| client.write_storage()),
            "send" => client.send(&step[1], Demo::Text(step[2].clone())).map(drop),
            other => panic!("{other}"),
        };
        if let Err(error) = done {
            failed.push(format!("{}: {error}", step[0]));
        }
    }
    let friends: std::collections::BTreeMap<String, String> =
        client.friends().into_iter().map(|f| (f.user, f.name.unwrap_or_default())).collect();
    let shown = serde_json::json!({
        "friends": friends, "vault": client.has_vault(), "locked": client.saved().state.storage_locked,
        "saved": client.storage_saved_at().is_some(), "number": client.device_number(), "got": got, "failed": failed,
        "why": client.drop_reasons(), "asked": *counted.1.lock().unwrap(),
    });
    std::fs::write(&file, shown.to_string()).unwrap();
}
