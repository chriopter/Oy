//! One upload for several chats (spec 4.3) and a version from before it on the same state: an update taken back, or its
//! extension still running. By hand: `OLD_BIN` is `old_client.rs` built in that version (see `large_groups.rs`).

use oy_client::demo::Demo;
use oy_client::shared::{self, Locked, Target, Turns};
use oy_client::{media, Client, Error, Event, Push, Response, Transport};
use oy_hub::config::{AppConfig, Config};
use oy_hub::{push, Hub};
use std::io::Read;
use std::sync::{Arc, Mutex};

fn hub() -> (String, Vec<u8>) {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async move {
            let mut demo = AppConfig::for_tests("demo");
            demo.add_devices = true;
            let zk = demo.zk_params.clone();
            let config = Config { apps: vec![demo], ..Config::for_tests() };
            let hub = Hub::new(config, Arc::new(push::Recorder::default())).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send((format!("http://{}", listener.local_addr().unwrap()), zk)).unwrap();
            hub.serve(listener, std::future::pending::<()>()).await
        })
    });
    let (url, zk) = rx.recv().unwrap();
    let secret: zkgroup::ServerSecretParams = zkgroup::deserialize(&zk).expect("the app's zk params");
    (url, zkgroup::serialize(&secret.get_public_params()))
}

struct Http(String, reqwest::blocking::Client);

impl Transport for Http {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let mut request = self.1.request(method.parse().unwrap(), format!("{}{path}", self.0)).body(body.to_vec());
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let app = request.header(oyip::net::api::HEADER_APP, "demo/cli/1");
        let response = app.send().map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        response.take(64 << 20).read_to_end(&mut body).map_err(|e| e.to_string())?;
        Ok(Response { status, body })
    }
}

fn line(url: &str) -> Arc<dyn Transport> {
    let http = || Arc::new(Http(url.to_owned(), reqwest::blocking::Client::new()));
    let pq = oy_hub::ohttp::pq_key_config(oy_hub::config::TEST_OHTTP_PQ_KEY_ID, &oy_hub::config::TEST_OHTTP_PQ_KEY);
    Arc::new(oy_client::ohttp::Ohttp::new(http(), http(), vec![pq]))
}

struct One(Mutex<Client<Demo>>);

impl Locked for One {
    type Content = Demo;
    type Error = Error;
    fn step<T>(&self, step: impl FnOnce(&mut Client<Demo>) -> T) -> Result<T, Error> {
        Ok(step(&mut self.0.lock().unwrap()))
    }
}

fn someone(url: &str, zk: &[u8], name: &str) -> Client<Demo> {
    let mut client = Client::register_username(line(url), name, None, None, Push::none()).unwrap();
    client.set_zk_params(zk).unwrap();
    client
}

#[test]
#[ignore = "needs OLD_BIN"]
fn a_state_an_older_client_saved_in_between_loses_no_photo() {
    let old = std::env::var("OLD_BIN").expect("OLD_BIN");
    let (url, zk) = hub();
    let dir = std::env::temp_dir().join(format!("oy-shared-old-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for (n, online) in [false, true].into_iter().enumerate() {
        let ann = One(Mutex::new(someone(&url, &zk, &format!("SHAREANN{n}"))));
        let mut friends: Vec<_> = (0..3).map(|i| someone(&url, &zk, &format!("SHAREBEN{n}{i}"))).collect();
        let (turns, plain) = (Turns::default(), b"a dog".as_slice());
        let give = |ann: &One, to: &str| {
            let (sealed, ciphertext) = media::seal(plain, 1, 1).unwrap();
            let to = Target::User(to.to_owned());
            let (named, _) = shared::upload_shared(ann, &turns, &to, "pick", &sealed, &ciphertext).unwrap();
            shared::send(ann, &to, Demo::Media(named.clone())).unwrap();
            named
        };
        let first = give(&ann, friends[0].user_id());
        assert_eq!(give(&ann, friends[1].user_id()), first, "one upload");

        let file = dir.join("state.json");
        let saved = ann.0.lock().unwrap().saved();
        std::fs::write(&file, serde_json::to_vec(&(&url, &zk, if online { "online" } else { "" }, &saved)).unwrap())
            .unwrap();
        let ran = std::process::Command::new(&old).env("STATE", &file).arg("--nocapture").output().unwrap();
        assert!(ran.status.success(), "{}", String::from_utf8_lossy(&ran.stderr));
        let (after, _): (oy_client::Saved<Demo>, Option<[u8; 32]>) =
            serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!(after.state.contacts.len(), saved.state.contacts.len());

        // Back on this version: the third gets it, the upload shared still or one of its own, and all three have it.
        let mut client = Client::restore(line(&url), &after).unwrap();
        client.set_zk_params(&zk).unwrap();
        let ann = One(Mutex::new(client));
        give(&ann, friends[2].user_id());
        ann.0.lock().unwrap().age_shared_media_for_tests();
        ann.step(|c| c.sync(0).and_then(|_| c.after_sync())).unwrap().unwrap();
        for friend in &mut friends {
            let events = friend.sync(0).unwrap();
            let got: Vec<_> = events
                .iter()
                .filter_map(|e| match e {
                    Event::Message { content: Demo::Media(media), .. } => Some(media.clone()),
                    _ => None,
                })
                .collect();
            assert_eq!(got.len(), 1, "once: {events:?}");
            let transport = friend.transport();
            assert_eq!(media::fetch_open(transport.as_ref(), &got[0]).unwrap().as_deref(), Some(plain));
            media::ack_once(transport.as_ref(), &friend.ack_key(), &got[0].id).unwrap();
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}
