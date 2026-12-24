//! The apps one Oy network serves (SPEC.md, Apps): each with accounts of its own, told apart by configuration only
//! (`[apps.NAME]` in oy.toml, `config::AppConfig`), never by code. What sets them apart at run time: their limits and
//! request buckets, their server certificate (its key id their devices accept), their zkgroup params, their push
//! credentials and texts. Shared: the OHTTP keys, the trust root, the database and Murmur.
//!
//! `Apps` is built at start and again by `oy reload` (`Hub::reload_apps`); a request holds the `App` it was admitted
//! as, so a reload never changes one under way.

use crate::config::{AppConfig, DEFAULT_APP};
use crate::limiter::Requests;
use crate::{certificate, groups, push};
use std::collections::BTreeMap;
use std::sync::Arc;

/// One app at run time.
pub struct App {
    pub config: AppConfig,
    /// Signs its devices' sender certificates.
    pub signer: certificate::Signer,
    /// Its groups' zkgroup keys.
    pub zk: groups::Zk,
    pub pusher: push::Pusher,
    /// Its requests' buckets (spec 4.1), kept across a reload that leaves their limits as they were.
    pub requests: Arc<Requests>,
}

impl App {
    pub fn name(&self) -> &str {
        &self.config.name
    }
}

/// Every app this network serves, by name, and a digest of their configuration (what `oy status` compares).
pub struct Apps {
    by_name: BTreeMap<String, Arc<App>>,
    digest: String,
}

impl Apps {
    /// The apps of `configs`, checked: names valid and once each, one trust root for all and a key id of its own for
    /// each. `before`'s request buckets are kept for an app whose request limits did not change.
    pub fn build(
        configs: &[AppConfig],
        transport: Arc<dyn push::Transport>,
        before: Option<&Apps>,
        hour_ms: u64,
    ) -> Result<Apps, String> {
        if configs.is_empty() {
            return Err("no app: oy.toml names none in [apps.NAME]".into());
        }
        let mut by_name = BTreeMap::new();
        let mut roots = Vec::new();
        let mut key_ids: BTreeMap<u32, String> = BTreeMap::new();
        for config in configs {
            let name = &config.name;
            if !crate::config::valid_app_name(name) {
                return Err(format!("app {name:?}: a name is 2 to 16 of a-z, 0-9 and -, a letter first"));
            }
            let signer = certificate::Signer::from_bytes(&config.server_certificate)
                .map_err(|e| format!("app {name}: server certificate: {e}"))?;
            if let Some(other) = key_ids.insert(signer.key_id(), name.clone()) {
                return Err(format!("apps {other} and {name}: one server certificate key id ({})", signer.key_id()));
            }
            roots.push(signer.root());
            let zk = groups::Zk::from_bytes(&config.zk_params).map_err(|e| format!("app {name}: zk params: {e}"))?;
            let pusher = push::Pusher::new(
                transport.clone(),
                config.apns.as_ref(),
                config.fcm.as_ref(),
                config.unifiedpush,
                config.push_text.clone(),
            )
            .map_err(|e| format!("app {name}: {e}"))?;
            let limits = &config.limits;
            let wanted =
                (limits.requests_per_pair, limits.request_recipients_per_sender, limits.requests_per_recipient);
            let requests = before
                .and_then(|apps| apps.get(name))
                .filter(|app| {
                    let l = &app.config.limits;
                    (l.requests_per_pair, l.request_recipients_per_sender, l.requests_per_recipient) == wanted
                })
                .map(|app| app.requests.clone())
                .unwrap_or_else(|| Arc::new(Requests::new(wanted.0, wanted.1, wanted.2, hour_ms)));
            let app = App { config: config.clone(), signer, zk, pusher, requests };
            if by_name.insert(name.clone(), Arc::new(app)).is_some() {
                return Err(format!("app {name}: named twice"));
            }
        }
        roots.dedup();
        if roots.len() > 1 {
            return Err("the apps' server certificates name more than one trust root: the network has one".into());
        }
        // Each app's groups under params of its own: one app's credentials never hold in another's groups.
        let mut params: BTreeMap<&[u8], &str> = BTreeMap::new();
        for config in configs {
            if let Some(other) = params.insert(&config.zk_params, &config.name) {
                return Err(format!("apps {other} and {}: one set of zk params", config.name));
            }
        }
        if let Some(before) = before {
            continuous(before, &by_name)?;
        }
        Ok(Apps { by_name, digest: digest(configs) })
    }

    pub fn get(&self, name: &str) -> Option<&Arc<App>> {
        self.by_name.get(name)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Arc<App>> {
        self.by_name.values()
    }

    pub fn names(&self) -> Vec<&str> {
        self.by_name.keys().map(String::as_str).collect()
    }

    /// A digest of every app's configuration, keys as their hashes: equal on two nodes whose `[apps.*]` say the same.
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// The app of requests that name none, if this network serves it.
    pub fn default_app(&self) -> Option<&Arc<App>> {
        self.get(DEFAULT_APP)
    }
}

/// What a reload may never change (`oy reload`): the network's trust root (every device pins it), and an app's key id
/// (its devices accept only that one) and zk params (its groups and the credentials its devices hold). Changing them
/// takes a new app, or a release of its clients first; a reload that tries is refused whole.
fn continuous(before: &Apps, after: &BTreeMap<String, Arc<App>>) -> Result<(), String> {
    let root = |apps: &mut dyn Iterator<Item = &Arc<App>>| apps.next().map(|app| app.signer.root());
    if let (Some(was), Some(is)) = (root(&mut before.iter()), root(&mut after.values())) {
        if was != is {
            return Err("the apps' trust root differs from the one served: a reload never changes it".into());
        }
    }
    for (name, app) in after {
        let Some(old) = before.get(name) else { continue };
        if old.signer.key_id() != app.signer.key_id() {
            return Err(format!(
                "app {name}: server certificate key id {} is not the served {}: a reload never changes it",
                app.signer.key_id(),
                old.signer.key_id()
            ));
        }
        if old.config.zk_params != app.config.zk_params {
            return Err(format!("app {name}: zk params differ from the served ones: a reload never changes them"));
        }
    }
    Ok(())
}

/// The app `yo` of the test hubs, alone: for tests that need an `App` without a hub.
#[cfg(test)]
pub(crate) fn test_app() -> Arc<App> {
    app_of(AppConfig::for_tests(DEFAULT_APP))
}

/// `test_app` with a configuration of the test's.
#[cfg(test)]
pub(crate) fn app_of(config: AppConfig) -> Arc<App> {
    let apps = Apps::build(&[config], Arc::new(push::Recorder::default()), None, 3_600_000).expect("the test app");
    apps.default_app().expect("yo").clone()
}

fn digest(configs: &[AppConfig]) -> String {
    let mut text = String::new();
    let hash = |bytes: &[u8]| oyip::b64(&oyip::sha256(bytes));
    for c in configs {
        text += &format!(
            "{}|{}|{:?}|{}|{:?}|{:?}|{:?}|{}|{}|{}|{}|{}|{}|{}|{:?}|{}|{:?}|{:?}|{}|{}|{}|{:?}\n",
            c.name,
            c.disabled,
            c.limits,
            c.group_size,
            c.total_accounts,
            c.total_blob_bytes,
            c.min_app,
            c.name_min,
            c.name_attest,
            c.name_min_attested,
            c.name_min_unattested,
            c.add_devices,
            c.attest,
            c.play_package,
            c.apple_app_ids,
            c.apple_development,
            c.apns.as_ref().map(|a| (&a.key_id, &a.team_id, &a.topic, hash(a.key_pem.as_bytes()))),
            c.fcm.as_ref().map(|f| hash(f.service_account_json.as_bytes())),
            hash(&c.server_certificate),
            hash(&c.zk_params),
            c.play_keys.as_ref().map(|k| hash(&[&k.decrypt[..], &k.verify].concat())).unwrap_or_default(),
            c.push_text,
        );
        // Only when on: an app without the vault keeps the digest it had before the setting.
        if c.vault {
            text += "vault\n";
        }
        if c.unifiedpush {
            text += "unifiedpush\n";
        }
        if let Some(builds) = &c.group_send {
            text += &format!("group_send {builds:?}\n");
        }
    }
    oyip::b64(&oyip::sha256(text.as_bytes()))
}

#[cfg(test)]
mod tests {
    use crate::config::{AppConfig, Config};
    use crate::Hub;
    use axum::http::StatusCode;
    use std::sync::Arc;

    /// The mesh's upload trigger holds the most any app allows a user, field by field; each app's own quota is
    /// checked before it.
    #[test]
    fn the_meshs_blob_limits_are_the_most_any_app_allows() {
        use crate::config::Limits;
        let small = Limits { blobs_per_user_day: 5, blob_bytes_per_user_day: 900, ..Limits::default() };
        let big = Limits { blobs_per_user_day: 50, blob_bytes_stored_per_user: 7, ..Limits::default() };
        let most = crate::db::most_blob_quota([&small, &big].into_iter());
        assert_eq!((most.per_day, most.bytes_per_day), (50, Limits::default().blob_bytes_per_user_day.max(900)));
        assert_eq!(most.stored, Limits::default().blob_bytes_stored_per_user);
    }

    /// Test 15 of the two-app series, by the mesh's rows: during a rolling reload, a node that does not know an app
    /// another member already serves answers its requests "later" (`503`), never "no such app" (`404`), so a client
    /// tries again instead of giving up; an app no member knows is `404`, also one a removed node's row still names.
    #[test]
    fn an_app_a_member_serves_is_later_and_a_removed_nodes_row_is_nothing() {
        use crate::db::served_in_mesh;
        let row = |node: &str, names: &str| (node.to_owned(), names.to_owned(), String::new());
        let rows = [row("hub-0", "yo"), row("hub-1", "yo,alpha"), row("hub-9", "yo,beta")];
        let members = ["hub-0".to_owned(), "hub-1".to_owned()];
        assert!(served_in_mesh(&rows, &members, "alpha"), "hub-1 serves it: later");
        assert!(!served_in_mesh(&rows, &members, "beta"), "only hub-9, removed, named it");
        assert!(!served_in_mesh(&rows, &members, "alph"), "a name, not a part of one");
    }

    /// What `oy status` says of the apps: a removed node's row is left out, a member without a row or rows that
    /// cannot be read are never "the same everywhere".
    #[test]
    fn drift_counts_members_only_and_an_unread_mesh_is_no_agreement() {
        use crate::ops::apps_drift;
        let row = |node: &str, digest: &str| (node.to_owned(), "yo".to_owned(), digest.to_owned());
        let members = ["hub-0".to_owned(), "hub-1".to_owned()];
        let same =
            apps_drift(&["yo"], "d", Ok(vec![row("hub-0", "d"), row("hub-1", "d"), row("hub-9", "x")]), &members);
        assert_eq!(same["same_everywhere"], true, "{same}");
        assert_eq!(same["nodes"].as_array().unwrap().len(), 2);
        let missing = apps_drift(&["yo"], "d", Ok(vec![row("hub-0", "d")]), &members);
        assert_eq!((missing["same_everywhere"].clone(), missing["missing"].clone()), (false.into(), json(&["hub-1"])));
        let unread = apps_drift(&["yo"], "d", Err(rusqlite::Error::InvalidQuery), &members);
        assert_eq!(unread["same_everywhere"], false);
        assert!(unread["error"].as_str().unwrap().contains("cannot be read"));
    }

    fn json(names: &[&str]) -> serde_json::Value {
        serde_json::json!(names)
    }

    /// A reload waits for the leader of the mesh, up to ten seconds, and the connection the answer comes on may be driven
    /// by the hub's own runtime, which has one thread on a server with one CPU: the wait must not hold that thread.
    #[tokio::test(flavor = "current_thread")]
    async fn a_reload_does_not_hold_the_hub_while_it_waits() {
        let hub =
            crate::Hub::new(crate::config::Config::for_tests(), Arc::new(crate::push::Recorder::default())).unwrap();
        let (answer, answered) = std::sync::mpsc::channel();
        let answered = std::sync::Mutex::new(answered);
        hub.set_reloader(move || {
            let wait = std::time::Duration::from_secs(5);
            answered.lock().unwrap().recv_timeout(wait).map_err(|_| "the hub stood still".to_owned())?;
            Err("read".into())
        });
        tokio::spawn(async move { answer.send(()) });
        assert_eq!(hub.reload_apps().await, Err("read".into()));
    }

    /// Every node notes its apps and their digest in the mesh; a row of a node no longer a member answers nothing;
    /// a reload whose write to the mesh fails is refused and leaves the apps served before.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_app_another_node_serves_is_later_here() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg: toml::Table = toml::from_str(include_str!("../tests/fixtures/node.toml")).unwrap();
        let node = cfg["node"].as_table_mut().unwrap();
        node.insert("id".into(), "hub-0".into());
        node.insert("listen".into(), "127.0.0.1:0".into());
        node.insert("data_dir".into(), dir.path().join("data").to_str().unwrap().into());
        let path = dir.path().join("murmur.toml");
        std::fs::write(&path, toml::to_string(&cfg).unwrap()).unwrap();
        let murmur = crate::config::MurmurConfig {
            config: path,
            join: None,
            new_mesh: true,
            number: None,
            collect_deletes: Default::default(),
        };
        let config = Config { murmur: Some(murmur), ..Config::for_tests() };
        let hub = tokio::task::block_in_place(|| Hub::new(config, Arc::new(crate::push::Recorder::default()))).unwrap();
        tokio::task::block_in_place(|| hub.note_apps()).unwrap();
        // A node removed from the mesh left its row, naming alpha: no member serves alpha, so it is none such here
        // (not "later" for good).
        let store = hub.db.murm.as_ref().unwrap();
        let other = crate::murmur::statement(
            "INSERT INTO node_app(node, names, digest, at) VALUES ('hub-9', 'yo,alpha', 'newer', 0)",
            &[],
        )
        .unwrap();
        tokio::task::block_in_place(|| store.wait(store.execute(other))).unwrap();
        assert!(hub.app("yo").is_ok());
        assert_eq!(hub.app("alpha").err().map(|r| r.0), Some(StatusCode::NOT_FOUND), "a removed node's row");
        assert_eq!(hub.app("zeta").err().map(|r| r.0), Some(StatusCode::NOT_FOUND), "no node knows it");
        let nodes = hub.db.nodes_apps().unwrap();
        assert_eq!(nodes.len(), 2);
        assert!(nodes
            .iter()
            .any(|(node, names, digest)| node == "hub-0" && names == "yo" && digest == hub.apps().digest()));
        let status = crate::ops::apps_drift(&["yo"], hub.apps().digest(), Ok(nodes), &hub.db.mesh_members().unwrap());
        assert_eq!(status["same_everywhere"], true, "hub-9 is no member: {status}");
        // This node reloads with alpha: served here too, and its row says so.
        let (yo, alpha) = (AppConfig::for_tests("yo"), AppConfig::for_tests("alpha"));
        tokio::task::block_in_place(|| hub.set_apps(vec![yo.clone(), alpha.clone()])).unwrap();
        assert!(hub.app("alpha").is_ok());
        let nodes = hub.db.nodes_apps().unwrap();
        assert!(nodes.iter().any(|(node, names, _)| node == "hub-0" && names == "alpha,yo"));
        // The mesh's upload limits cannot be written: the reload is refused, and what was served stays.
        let served = hub.apps().digest().to_owned();
        hub.db.conn().execute_batch("DROP TABLE stray.blob_limits").unwrap();
        let mut changed = alpha;
        changed.limits.blobs_per_user_day = 1;
        let refused = tokio::task::block_in_place(|| hub.set_apps(vec![yo, changed])).unwrap_err();
        assert!(refused.contains("upload limits"), "{refused}");
        assert_eq!(hub.apps().digest(), served);
    }
}
