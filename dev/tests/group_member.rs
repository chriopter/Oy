//! A member of a group in any release, for `mixed_groups.rs` (`MEMBERS`): this file as `dev/tests/tests/group_member.rs`
//! of that release, built there (`cargo test --no-run -p oy-tests --test group_member`), without the lines marked 0100
//! before v0.10.0; v0.4.0's tests need `serde_json` too. It takes what to do from the file `STATE`, opens its database
//! as its app does (or the state given instead), does it, and writes back what it showed and its state as text.
use oy_client::demo::Demo;
use oy_client::statedb::{DbStore, Loaded, StateDb};
use oy_client::{Event, Push, Response, Transport};
use serde_json::{json, Value};
use std::io::Read;
use std::sync::{Arc, Mutex};

type Client = oy_client::Client<Demo>;
const KEY: [u8; 32] = [9; 32];

struct Http(String, String, reqwest::blocking::Client);

impl Transport for Http {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let mut request = self.2.request(method.parse().unwrap(), format!("{}{path}", self.0)).body(body.to_vec());
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let response = request.header(oyip::net::api::HEADER_APP, &self.1).send().map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        response.take(64 << 20).read_to_end(&mut body).map_err(|e| e.to_string())?;
        Ok(Response { status, body })
    }
}

/// How many messages went to several accounts at once, how many deliveries to one.
struct Counted(Arc<dyn Transport>, Mutex<(u32, u32)>);

impl Transport for Counted {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let mut went = self.1.lock().unwrap();
        went.0 += u32::from(path == "/v1/group-send" || path.ends_with("/group-send"));
        went.1 += u32::from(method == "POST" && path.starts_with("/v1/inbox/") && !path.ends_with("/ack"));
        drop(went);
        self.0.request(method, path, headers, body)
    }

    fn authenticated(&self) -> bool {
        self.0.authenticated()
    }
}

#[test]
fn a_member() {
    let Ok(file) = std::env::var("STATE") else { return };
    let mut given: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let text = |v: &Value| v.as_str().unwrap().to_owned();
    let (url, app) = (text(&given["url"]), text(&given["app"]));
    let zk: Vec<u8> = serde_json::from_value(given["zk"].take()).unwrap();
    let ahead = given["ahead"].as_u64().unwrap();
    let http = || Arc::new(Http(url.clone(), app.clone(), reqwest::blocking::Client::new()));
    let pq = oy_hub::ohttp::pq_key_config(oy_hub::config::TEST_OHTTP_PQ_KEY_ID, &oy_hub::config::TEST_OHTTP_PQ_KEY);
    let line = Arc::new(Counted(Arc::new(oy_client::ohttp::Ohttp::new(http(), http(), vec![pq])), Default::default()));
    let db = Arc::new(StateDb::open_fresh(text(&given["db"]), KEY, Arc::new(|_| {})).unwrap());
    let new_in = |client: &mut Client| client.persist_to(Arc::new(DbStore::new(db.clone(), None, None)), KEY).unwrap();
    let mut client = match (given["saved"].take(), db.load::<Demo>(None, &KEY).unwrap()) {
        (Value::Null, Loaded::Newer { word, state, records }) => {
            let (mut client, _) = Client::from_snapshot(line.clone(), *state, records, false).unwrap();
            client.keep_in(Arc::new(DbStore::new(db.clone(), Some(word), None)), KEY);
            client
        }
        (Value::Null, _) => {
            let name = given["name"].as_str().unwrap();
            let mut client = Client::register_username(line.clone(), name, None, None, Push::none()).unwrap();
            new_in(&mut client);
            client
        }
        (saved, _) => {
            let mut client = Client::restore(line.clone(), &serde_json::from_value(saved).unwrap()).unwrap();
            new_in(&mut client);
            client
        }
    };
    client.set_zk_params(&zk).unwrap();
    let wall = || std::time::UNIX_EPOCH.elapsed().unwrap().as_millis() as u64;
    client.set_clock(Arc::new(move || wall() + ahead));
    client.set_group_send(true).unwrap(); // 0100
    client.set_least_at_once_for_tests(1); // 0100
    let (mut shown, mut group) = (Vec::new(), String::new());
    let mut take = |events: Vec<Event<Demo>>| {
        for event in events {
            if let Event::GroupMessage { content: Demo::Text(text), .. } = event {
                shown.push(text);
            }
        }
    };
    for step in given["steps"].as_array().unwrap() {
        let what = text(&step[1]);
        match step[0].as_str().unwrap() {
            "group" => {
                let members: Vec<String> = serde_json::from_value(step[2].clone()).unwrap();
                let (id, events) = client.create_group(&what, &members).unwrap();
                group = id;
                take(events);
            }
            "accept" => take(client.accept_group(&what).unwrap()),
            "say" => take(client.send_group(&what, Demo::Text(text(&step[2]))).unwrap_or_default()),
            "round" => {
                client.pass_time_for_tests(3_600_001);
                take(client.sync(0).unwrap_or_default());
                let _ = client.acknowledge_only(|_| true);
                let _ = client.after_sync();
                take(client.maintenance().unwrap_or_default());
            }
            other => panic!("{other}"),
        }
    }
    let _ = client.acknowledge_only(|_| true);
    // Saved with the database, the last step too.
    let _ = client.maintenance();
    let went = *line.1.lock().unwrap();
    let out = json!({
        "user": client.user_id(), "group": group, "shown": shown, "went": [went.0, went.1],
        "dropped": client.drop_reasons(), "saved": client.saved(),
    });
    std::fs::write(&file, serde_json::to_vec(&out).unwrap()).unwrap();
}
