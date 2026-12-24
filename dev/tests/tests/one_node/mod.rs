//! A hub in this process, the one node of a mesh of its own: only a node of a mesh takes a message to several accounts.
#![allow(dead_code)]

use oy_client::demo::Demo;
use oy_client::Saved;
use oy_hub::config::{AppConfig, Config, MurmurConfig};
use oy_hub::{push, Hub};
use oyip::net::api;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

/// The platform of the tests' clients, and the first build of it that reads such messages.
pub const READS_FROM: (&str, u64) = ("cli", 1);

/// A state as a release leaves it that does not know of messages encrypted once for a group: without all it holds of them.
/// One that reads the sessions on demand `leaves` others' keys beside them.
pub fn left_by_a_release_before(saved: &mut Saved<Demo>, leaves: bool) {
    let (key, waits) = (|name: &str| name.starts_with("g/"), |name: &str| name.starts_with("w/"));
    saved.records.retain(|name, _| leaves && key(name) || !key(name) && !waits(name));
    let state = &mut saved.state;
    (state.epoch, state.chains_in, state.group_send) = (None, None, false);
    state.own_chains.clear();
    state.chains_given.clear();
    state.sent_once.clear();
    state.waiting.clear();
    state.asked_again.clear();
    for (user, contact) in state.contacts.iter().map(|(u, c)| (u.clone(), c.clone())).collect::<Vec<_>>() {
        let mut contact = oy_client::state::Contact::clone(&contact);
        contact.reads.clear();
        state.contacts.insert(user, contact);
    }
}

/// A folder of a test's own, deleted with this, however the test ends.
pub struct Folder(pub PathBuf);

impl Folder {
    pub fn new(name: &str) -> Folder {
        let id = u64::from_ne_bytes(oy_client::identity::random());
        let folder = Folder(std::env::temp_dir().join(format!("oy-{name}-{id:x}")));
        std::fs::create_dir_all(&folder.0).unwrap();
        folder
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The hub: it stops with this, then its folder goes.
pub struct OneNode {
    pub url: String,
    /// The app's public group parameters.
    pub zk: Vec<u8>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
    // Dropped after `drop` has ended the hub.
    _folder: Folder,
}

impl Drop for OneNode {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Serves `app` on a free port of localhost, in a thread of its own, once it takes messages to several accounts.
pub fn serve(app: AppConfig) -> OneNode {
    serve_after(app, |_| {})
}

/// `serve`; `before` it serves, with its data there.
pub fn serve_after(mut app: AppConfig, before: impl FnOnce(&Path) + Send + 'static) -> OneNode {
    let (tx, rx) = std::sync::mpsc::channel();
    let (stop, stopped) = oneshot::channel::<()>();
    let folder = Folder::new("one-node");
    let dir = folder.0.clone();
    let app_name = app.name.clone();
    let secret: zkgroup::ServerSecretParams = zkgroup::deserialize(&app.zk_params).expect("the app's zk params");
    app.group_send = Some(vec![(READS_FROM.0.to_owned(), READS_FROM.1)]);
    let zk = zkgroup::serialize(&secret.get_public_params());
    let mut node = OneNode { url: String::new(), zk, stop: Some(stop), thread: None, _folder: folder };
    node.thread = Some(std::thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async move {
            let mut murmur: toml::Table =
                toml::from_str(include_str!("../../../../server/tests/fixtures/node.toml")).unwrap();
            let node = murmur["node"].as_table_mut().unwrap();
            node.insert("id".into(), "hub-0".into());
            node.insert("listen".into(), "127.0.0.1:0".into());
            node.insert("data_dir".into(), dir.join("data").to_str().unwrap().into());
            let config = dir.join("murmur.toml");
            std::fs::write(&config, toml::to_string(&murmur).unwrap()).unwrap();
            let murmur =
                MurmurConfig { config, join: None, new_mesh: true, number: None, collect_deletes: Duration::ZERO };
            let config = Config { apps: vec![app], murmur: Some(murmur), ..Config::for_tests() };
            let hub = tokio::task::block_in_place(|| Hub::new(config, Arc::new(push::Recorder::default()))).unwrap();
            // As `oy` does before it serves.
            tokio::task::block_in_place(|| hub.note_apps().and_then(|()| hub.claim_number())).unwrap();
            before(&dir);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(format!("http://{}", listener.local_addr().unwrap())).unwrap();
            let served = hub.clone().serve(listener, async { drop(stopped.await) }).await;
            hub.stop_node().await;
            served.unwrap();
        })
    }));
    let named = format!("{}/{}/{}", app_name, READS_FROM.0, READS_FROM.1);
    node.url = rx.recv().expect("the hub started (else its thread says why)");
    let end = Instant::now() + Duration::from_secs(60);
    let takes = || {
        let ask = reqwest::blocking::Client::new().get(format!("{}{}", node.url, api::FEATURES_PATH));
        let answer = ask.header(api::HEADER_APP, &named).send().ok()?;
        let features: serde_json::Value = serde_json::from_slice(&answer.bytes().ok()?).ok()?;
        (features["group_send"] == true).then_some(())
    };
    while takes().is_none() {
        assert!(Instant::now() < end, "it takes no messages to several accounts");
        std::thread::sleep(Duration::from_millis(50));
    }
    node
}
